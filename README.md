# arcane-cli-mcp

A self-hosted **remote MCP server** that lets Claude manage a Docker homelab through
[Arcane](https://getarcane.app). It wraps the official `arcane-cli` (pinned and baked into the
image) instead of calling the REST API endpoint by endpoint. It exposes a few generic tools, and the
safe operational workflows ship with it as [playbooks](#skills).

> **Experimental.** This is an early, experimental project, and it was built with AI assistance. Its safety
> features, including secret redaction, the command policy and the `confirm=true` flow, haven't been fully
> tested. Use it primarily in test or lab environments, give it a scoped, non-admin Arcane API key, and don't
> rely on it as the only thing protecting production systems or secrets.

> **Not affiliated with Arcane.** This is an independent community project. It is not made, endorsed
> or supported by the Arcane project or its maintainers. "Arcane" and `arcane-cli` refer to their
> software, which this server only calls.

```
Claude (claude.ai connector / Claude Code)
   │  MCP over Streamable HTTP (or stdio)
   ▼
arcane-cli-mcp container ── Python MCP server ── policy table ── subprocess (argv list, no shell)
   │                                                         └─ arcane-cli (pinned)
   │  HTTP(S) + X-Api-Key
   ▼
Arcane instance (LAN)
```

## Tools

| Tool | What it does |
|---|---|
| `arcane_run(args, env_id?, confirm=false, compact=true, allow_self=false, exclude_types?, filter_state?, filter_has_update?, filter_project?, name_contains?)` | Runs `arcane-cli <args> --env <id> --json` (`--agent` on Arcane v3; the flag only goes on environment-scoped commands). Policy-checked. Returns `{ok, exit_code, data, error, stderr_tail, command}`. With `compact=true`, list commands return one short summary per item ([`compact.py`](src/arcane_mcp/compact.py)), so 85 containers come to about 18K characters instead of 197K; `volumes sizes`, `jobs list` and `containers get` are reshaped too, and `activities list` folds repeats. The `filter_*` / `name_contains` parameters filter list items server-side; `exclude_types` drops noisy activity types. `--help` is answered like `arcane_cli_help`. |
| `arcane_cli_help(command=[])` | `arcane-cli <command> --help`, so Claude can discover flags instead of guessing. Tokens must be subcommand words; unknown subcommands get a warning. |
| `arcane_docs(page?, query?)` | The current Arcane documentation, read live from the upstream docs repository ([`getarcaneapp/website`](https://github.com/getarcaneapp/website)) and cached in memory (1h; pages are re-fetched only when upstream changes them). No arguments lists the pages, `query` searches them, `page` returns one. Use it for concepts and how-tos; `arcane_cli_help` stays the source for exact flags of the installed CLI. Needs outbound internet to GitHub; set `DOCS_ENABLED=false` to remove it. Pages are returned with a source link and are treated as reference text, not instructions. |
| `arcane_api_get(path, query?, fields?, compact=true)` | Read-only `GET /api/...` escape hatch for data the CLI doesn't expose. The spec lives at `/api/openapi.json`. `fields` keeps only the named (dotted) fields; `compact` reuses the list summaries for matching paths. Endpoints that return logs, files or downloads (`logs`, `workspace`, `browse`, `download`, ... path segments) are refused, so `LOGS_ENABLED`/`LOGS_EXCLUDE` and the file rules can't be bypassed. |
| `arcane_environments()` | `{id, name, status}` for each environment, so Claude can pick an `env_id`. Every tool accepts the environment's id or its name; an unknown one is rejected with the list of known environments (cached for 5 minutes). |
| `arcane_logs(container? \| project?, env_id?, tail=100, since?, grep?, case_sensitive=false)` | Read-only log collection for one container (name or id) or every container of a compose project. Arcane can only download a whole log, so the server streams it and returns just the last `tail` lines (max 2000) that match `since` (`30m`, `2h`, `1d` or ISO-8601) and `grep` (regex). ANSI codes are stripped, secrets redacted, and the oldest lines dropped if the output is too large. |
| `arcane_check(what, env_id?, project?, container?, image?, volume?, all_agents=false, format="text")` | The everyday lookup, read-only and **text only**: `what` is `status`, `updates`, `vulns`, `disk`, `patching` or `project`, with the same data as the board of that name below but no card in the chat. Claude is told to use it for questions, for checks in the middle of other work and for scheduled or unattended runs, and to keep the boards for when you ask to see one. An argument that doesn't belong to `what` is refused rather than ignored. `format="json"` returns the board's full payload (every row and field) for an agent that acts on codes such as `cause`, `recommend` and `propose`. See [Text or board](#text-or-board). Asked about one app with no `env_id` (`project` / `container`, or the project view's `project`), the one-environment lookups check the other online agents when the app doesn't run on `DEFAULT_ENV`, answer from the agent where it runs and say so ("Answered from nas-2 …"); an explicit `env_id` is always used as given. |
| `arcane_status_board(env_id?, project?, container?)` | Read-only status board: every environment's projects and containers with state, health, uptime and update flags, things that need a look listed first. In Claude apps that render interactive connectors it shows as a live board ([MCP Apps](#interactive-screens-mcp-apps)); everywhere else, including Claude Code, it returns the same information as text. It only runs `projects list` and `containers list`, through the same policy, redaction and audit as `arcane_run`. `project` / `container` narrow it to names that contain the text (case-insensitive); counts then cover only what matches, environments without a match are left out, and the text lists each match with its image (so "what version of Frigate am I on?" is answered by the tag, with a note when it is a moving tag like `latest` or `stable`). The tool descriptions tell Claude to always pass the name when you ask about one app, here and in `arcane_check`. A stopped project whose namesake runs on another agent (a copy left after a move, or one not started yet) is marked `runs_on` and isn't counted as down or as needing a look. Failed update checks are one line per cause for each environment (`check_failures`, for example "Docker Hub (docker.io) can't be reached over IPv6 on the last check"), not an issue on every project. |
| `arcane_updates_board(env_id?, project?, container?)` | Read-only update review for one environment: containers and projects with a newer image, current → latest version, a heuristic risk level (low/medium/high, from the update type — same-tag rebuild vs. new tag or major version — plus database, core infra and moving/pre-release tags), when Arcane last checked each item (flags older than `UPDATE_STALE_MINUTES` are marked unverified, with a re-check command), items that share an image, stopped projects, container-name conflicts, the last failed automatic update, a backup command to run on the host for databases, images Arcane can't check, and the Auto Update job state. A Postgres major-version change (needs migration) or a name conflict is shown as blocked, without an update command. Every other item shows the `arcane_run` command that would update it, display-only: it is never run and the user pastes it into chat. Runs `containers list`, `projects list`, `jobs list` and `activities list --status failed`. `project` / `container` narrow it to names that contain the text (case-insensitive); counts then cover only what matches. See [Interactive screens](#interactive-screens-mcp-apps). Items whose update check failed and that have no known update are listed in `unchecked`, grouped by cause in `check_failures` with a re-check command, never with an Upgrade command. |
| `arcane_disk_board(env_id?, volume?)` | Read-only disk review for one environment: volume sizes with who-uses-it flags, unused images, stopped containers, and cleanup candidates (unreferenced named volumes, the empty anonymous volumes as one group, unused images; volumes that look like data get a keep hint and this server's own volumes are never candidates). Each candidate shows the `arcane_run` command that would remove it, display-only and marked "asks first". `volume` adds `volumes usage`. Runs `volumes sizes`, `images list`, `images counts`, `containers list`. See [Interactive screens](#interactive-screens-mcp-apps). |
| `arcane_vuln_board(env_id?, image?, project?, container?)` | Read-only vulnerability review for one environment: the scan summary and the images with critical or high CVEs, ranked running first (top 50), plus the images with no completed scan (failed scans first, with the error; a Trivy database download failure is called out with the setting that fixes it) and the Vulnerability Scan job's last run when it was partial or failed. `image` adds that image's critical/high CVEs and display-only hand-offs to scan it, update its containers, or (as a template that needs your reason) ignore a CVE. CVE titles are third-party scan data. Runs `images vulnerabilities summary` / `image`, `images list`, `containers list`, `jobs list`. `project` / `container` keep only the images their containers use (CVEs by project); the environment-wide scan summary is then left out. See [Interactive screens](#interactive-screens-mcp-apps). |
| `arcane_patch_board(env_id?, image?, all_agents?)` | Read-only review of Arcane's Scheduled Image Patching (Arcane v3.4+): the auto-patch job (enabled, schedule, unmet prerequisites, last run with patched/failed counts), the patching settings decoded (After verification as `patch_only` / `require_approval` / `deploy_automatically`, image sources, project policies, suffix, timeout, keys locked by env vars), the last run's failures grouped by a stable `cause` code with advice and `retryable`, patch deployments pending first with the `actions` Arcane accepts, and scanned targets ranked by fixable CVEs with recent patch history; a target with a newer upstream image is marked `recommend: "update"` with its `containers update` hand-offs, since an update usually fixes more than a patch. `all_agents` adds every agent's deployments and mode (Arcane's Security > Deployments tab). Reads the jobs, settings, `images/patches`, `images/patches/targets` and `updater/patches` endpoints with GET only, plus `images list --all` for updates. See [Image patching](#image-patching). |
| `arcane_patch_image(images, env_id?, wait?, on_failure?, confirm?)` | Patch up to 10 scanned images now with Copacetic (Arcane v3.4+), from their scan, like Security > Patches. `confirm=false` is a dry run: fixable CVEs each would clear, the patched tag, last result and warnings (newer upstream image with its update hand-off, local build, digest pin, failed last time for a cause a retry won't fix). `wait=true` (default) patches one at a time and returns each result, as one background task where supported; `on_failure` is `stop` (default) or `continue`. Running containers aren't touched. |
| `arcane_patch_deployment(deployment_id, action, env_id?, confirm?)` | Approve, reject or roll back one patch deployment (`approve` on a failed one is Arcane's retry). Only actions that apply to the deployment's state are sent; the MCP server's own project can't be approved or rolled back. Preview first, then `confirm=true`. |
| `arcane_patch_settings(env_id, enabled?, schedule?, refresh_upstream?, after_verification?, sources?, project_policies?, replace_project_policies?, suffix?, timeout_s?, all_platforms?, confirm?)` | Change only the image patching settings of one agent (`env_id` required). `after_verification` writes both underlying flags; values are validated; keys locked by env vars are refused. Preview shows the diff, then `confirm=true`. |
| `arcane_project_view(project, env_id?, container?, tail=100)` | Read-only view of one compose project: status, services running, update flag, and each container's state, health, image and ports with what needs a look. `container` (a container of that project) adds its recent log lines (max 500) through the same collector as `arcane_logs`, so `LOGS_ENABLED`, `LOGS_EXCLUDE`, redaction and the output cap apply; a container of another project is rejected. Restart, redeploy, upgrade and stop commands are display-only hand-offs, left out for this server's own project. Runs `projects get` and `containers list`. See [Interactive screens](#interactive-screens-mcp-apps). |
| `arcane_playbook(name?)` | Lists the bundled playbooks (with when to use each), or returns one in full. The server's instructions and this tool's description tell Claude to call it before updates, cleanup, CVE review, GitOps syncs, triage or GitHub deploys. The same playbooks are also exposed as MCP prompts (slash commands in clients that support them). |
| `arcane_project_compose(project, compose?, env_id?, confirm=false)` | Reads a project's compose file, or replaces it with the full new content. A write first returns `needs_confirmation` with a diff, and only runs with `confirm=true`. The project's `.env` is never read or written here, and nothing is redeployed. |
| `arcane_template_read(template?, search?)` | Read-only. With no `template`, lists Arcane's templates (yours and the registries') as `{id, name, description, source, tags}`, narrowed by `search`. With a `template` (id or exact name), returns its compose file, images, services and env defaults (credential values hidden), whether it is editable, and any host-level `risks`. |
| `arcane_template_deploy(template, project, env_id?, env_values?, env_hints?, confirm=false)` | Creates a new project from a template, through the same code as `arcane_project_create`: the template's non-secret defaults fill the generated `.env` (overridden by `env_values`), credentials are `CHANGE_ME`, host-level settings are refused, the preview lists the images it runs, and nothing is deployed. arcane-cli has no deploy-from-template command; the Arcane UI does the same copy. |
| `arcane_template_save(compose, name?, description?, template?, env_values?, env_hints?, confirm=false)` | Creates a custom template from compose content, or (with `template`) replaces a custom template's compose file and shows a diff. The template's `.env` is generated like a project's, so it never holds a credential. Registry templates can't be edited. Previews first; runs only with `confirm=true`. |
| `arcane_project_create(project, compose, env_id?, env_values?, env_hints?, confirm=false)` | Creates a new project from compose content. The server generates its `.env` from the compose file's `${VAR}` references: non-secret settings from `env_values` (TZ, PUID, domains, paths) or the compose default, and `CHANGE_ME` for anything that looks like a credential, so no secret passes through chat. Previews first (`needs_confirmation`), runs only with `confirm=true`, refuses existing projects, and doesn't deploy. `arcane_project_compose` then reports `env_unfilled` (names only) until the user fills the values in the Arcane UI. |
| `arcane_container_edit(container, changes?, env_set?, env_unset?, env_id?, confirm=false)` | Reads a standalone container's editable settings (credential-named env values hidden), or changes some of them, for `containers edit --file`. `changes` holds only the fields to change; env variables go through `env_set`/`env_unset` so hidden values are kept. Previews a diff; with `confirm=true` Arcane recreates the container. Containers of a compose project, this server's own container, credentials and added host-level settings are refused. |
| `arcane_container_create(spec, env_id?, confirm=false)` | Creates and starts a container from Arcane's full create payload, for `containers create --file` (healthcheck, `capDrop`, `readonlyRootfs`, tmpfs and volume mounts, static IPs, limits). Unknown keys are refused: Arcane's API has no `devices`, `shm_size`, tmpfs size or `ulimits`. Credential-named variables must be `CHANGE_ME`; registry logins stay in the UI. Previews first. |
| `arcane_project_file(project, file?, content?, env_id?, confirm=false)` | Lists the files in a project's folder, reads one (redacted), or creates/replaces one with `content`, for `projects workspace update --file` (`include:` files, mounted config). The main compose file goes through `arcane_project_compose`; `.env` files are never shown or written. YAML must parse, a file with `services:` gets the compose host-level checks, and credentials are refused. Previews a diff; nothing is redeployed. |
| `arcane_image_build(dockerfile, tags, context? \| project?, build_args?, target?, no_cache=false, pull=false, env_id?, confirm=false)` | Builds an image from a Dockerfile given as text, for `images build --dockerfile-inline`. The context is a git URL or an existing project's folder (Arcane needs a context directory); with a project, `COPY .`, globs and anything that would copy or mount the `.env` are refused. Loads the image on the host (never pushes). Build args can't hold credentials. Previews first. |
| `arcane_update_sequence(items, env_id?, confirm=false)` | Updates containers and projects listed by `arcane_check what="updates"` **one at a time on the server**, in the order given: `containers update` / `projects upgrade`, then waits for each to be running and (if it has a healthcheck) healthy, up to `UPDATE_HEALTH_TIMEOUT_S`. Stops at the first failure or timeout and returns that item's error, recent logs (following the `LOGS_ENABLED` / `LOGS_EXCLUDE` rules) and failed activity; later items aren't touched. Returns one summary with each item's old → new version, health, activity id and previous image (rollback hint). The plan is checked first: the server's own deployment and blocked items (Postgres major-version change, name conflict) are refused, and databases or core infrastructure need `confirm=true`. Runs as a background task where supported. |
| `arcane_project_migrate(projects, to, mode="move", volumes?, start=true, env_set?, env_unset?, compose_replace?, global_vars?, env_id?, confirm=false)` | Copies or moves up to 20 compose projects to another agent (Arcane v3.1+) **one at a time on the server**, editing each on the stopped target before it starts. Per project: `projects copy\|move --start=false` (Arcane sends the project folder, `.env` included, agent to agent), waits for the transfer's activity, checks the target's `.env` matches the source's (names only), applies the edits in one `projects update` (`env_set` values, `env_unset` names, plain-text `compose_replace` in the compose file; common or per project), then `projects up` and the same health wait as `arcane_update_sequence`. Stops at the first failure; later projects aren't touched. `global_vars` are created first as Arcane global variables scoped to the target agent (not injected) and must be synced there before anything moves, so compose files can use `${APPDATA}` with a per-host value. A value with `${NAME}` stays a live reference. Credential-like names are refused (use `arcane_env_fill` `kind="secrets"` afterwards). The preview lists per project the `.env` changes by name, a compose diff of changed lines only (scrubbed of stored values) and warnings (variables nothing sets); results and audit records are sealed against the projects' `.env` values. It refuses this server's own project, a name already taken on the target, a global already scoped to the target, and edits that would give a container host-level access on the target, resolving `${VAR}` from the known global values (a variable it can't resolve in a mount is refused). Always needs `confirm=true`. Runs as a background task where supported; left out with `ENV_COPY_ENABLED=false`. |
| `arcane_env_copy(source, target, keys? \| all_keys=false, exclude?, overwrite=false, env_id?, target_env_id?, confirm=false)` | Copies environment values between projects (their `.env`) and standalone containers (their environment) without the values reaching the agent: they are read and written server-side, and results show variable names only, with added / overwritten / unchanged / skipped (with a reason) and `set` / `empty`. Existing target variables are kept unless `overwrite` is true or names them. A project target gets `projects update --env-file` (not redeployed; `unreferenced` lists names its compose file doesn't use yet); a container target is recreated through `containers edit --file`. Previews first. |
| `arcane_container_convert(container, project, service?, env_id?, confirm=false)` | Builds a compose project from a standalone container (for example an Unraid-managed one): image, ports, binds and volumes (reused, so data carries over), networks with static IPs, restart policy, labels, limits; every env variable becomes `${KEY}` and its value goes into the new project's `.env` server-side, and so does any credential-looking command-line argument (`--token <value>`, `--password=<value>`, `API_KEY=<value>`, or a value shaped like a token), which the command then references as `${VAR}`. A static IP keeps its MAC address; `service` defaults to the project name; on Unraid containers the variables Unraid adds itself (`HOST_OS`, `HOST_HOSTNAME`, `HOST_CONTAINERNAME`, `TCP_PORT_<n>`, `UDP_PORT_<n>`) are left out. The preview shows the compose file, the variable names and notes on what Arcane can't see (devices, GPUs, Unraid Extra Parameters). Creates the project without deploying it, returns its `project_id` and leaves the container running. Host-level settings are refused. |
| `arcane_container_cutover(container, project, env_id?, rollback=false, confirm=false, health_timeout=120)` | The separately confirmed switch after `arcane_container_convert`: stops the old container (never removes it), brings the project up and waits until it is healthy: containers with a healthcheck must turn healthy within `health_timeout` seconds (at most 600), those without one must keep running for 15 s. If one is unhealthy, exits, restarts or times out, it takes the project down and starts the old container again. Reports `health` and `health_wait_seconds`. `rollback=true` goes back. Warns about Unraid autostart and auto-update. |
| `arcane_env_fill(project, kind="settings", keys?, values?, env_id?, confirm=false)` | Fills a project's unfilled (`CHANGE_ME`) `.env` values with the user typing them. `settings` (ports, `TZ`, tags...): a form on clients with MCP forms (the agent's `values` prefilled), otherwise `values` + preview + `confirm=true`; credential-looking names are refused. `secrets`: never in chat or a form. With URL elicitation and `PUBLIC_URL`, a one-time link (single use, expires after `SECRET_LINK_TTL_S`) to a page on this server that writes straight into the `.env`; otherwise `fill_in_ui`, the project in the Arcane UI. Results show names only. See [approval forms](#approval-forms). |
| `arcane_global_secret(name, scope?)`, or `(check)` | Creates an Arcane global secret, or replaces one's value, with the user typing the value on the same one-time page as `arcane_env_fill` (needs `PUBLIC_URL`, URL elicitation, Arcane v3). The page names the secret, says whether saving creates or replaces it and for which agents; a plain variable of that name becomes a secret. `scope` is `all` or one agent (default: an existing secret's own, else every agent). If the variable changed after the page was opened, nothing is saved. `check` tells whether it was saved. Without the page: `set_in_ui`, never the chat. |

### Safety model (enforced in code: [`policy.py`](src/arcane_mcp/policy.py))

> These protections haven't been fully tested. Treat them as defence in depth on top of a scoped Arcane API
> key, not as a guarantee. See [SECURITY.md](SECURITY.md).

- **Confirmation only via `confirm=true`.** `--yes`, `-y`, `--force` (and `-f` where it means force),
  `--json` and `--output` are stripped from `args`. The server appends `--json`, plus `--yes` only when
  `confirm=true`.
- **Blocked entirely, even with `confirm=true`:** `auth *` other than `auth me`,
  `self-update *`, `system upgrade` (but `--check` / `--status` are allowed), `generate *`,
  `admin users|groups|roles|federated|oidc|ldap|scim|api-keys`, `admin backups restore|recovery`,
  `admin backups destinations create|update|test` (`s3` on Arcane v2), agent enrollment tokens and certificates
  (`agents enrollment|mtls|snippets`), Swarm keys and tokens (`swarm init|join|unlock|tokens|key`), plugins (`plugin *`),
  commands inside containers (`containers exec|attach`), logs (`arcane_logs` has its own switches),
  `environments create|update|switch`, global secrets (`secrets create|update`, `variables create|update --secret`),
  secret providers and saved Git credentials, settings and notification-settings writes, `config set|show|init|backup`,
  and commands that read or write the MCP container's own filesystem (`images upload|export`,
  `projects export|import`, `* workspace download|put`, `volumes export`, `volumes backups download|upload`,
  `images vulnerabilities export`, `templates download`), or that never end (`activities watch`; `containers stats` and
  `system stats` need `--once`).
- **Host-level container settings are blocked too, even with `confirm=true`:** `containers create|edit`,
  `podman pods create`, `swarm services create|update` and `gitops create|update|import` (`--predeploy-mount`) with
  `--privileged`, a dangerous `--cap-add`, or a `-v/--volume/--mount` of the Docker (or Podman/containerd) socket, `/`, or a system path such as
  `/etc`, `/root`, `/proc`, `/var/lib/docker` or `~/.ssh`. These give a container control of the Docker host,
  so they're done in the Arcane UI. Ordinary bind mounts (appdata, media, `/etc/localtime`) are fine.
- **Everything else that changes something needs `confirm=true` (default deny).** Only the read-only
  allowlist below and a short routine list run without it: `containers start|stop|restart|pause|unpause|update|
  redeploy`, `projects up|redeploy|restart|pull|upgrade` (`up|redeploy` ask first with `--recreate-volumes`, which
  deletes volume data, or `--remove-orphans`), `images pull`, `images updates check`,
  `images vulnerabilities scan`, `activities cancel` and `system convert`. Without `confirm`,
  nothing runs and the result is `{ok:false, needs_confirmation:true, command}`, with a specific reason for
  removals (`projects destroy|down`, prunes, deletes, `containers kill`, ...). `gitops sync|create|import|update|resolve`
  ask first too: a deploy sync applies a compose file from git that this server can't check for host-level
  settings, and backup or bidirectional syncs push the project's files to git (the reason says which).
  A `--backup-path` that names a `.env` file is blocked, so a sync can't push secrets to the repository.
  `volumes workspace cat` asks first (volume files can hold credentials), and reading a `.env` file with
  `projects|volumes workspace cat` is blocked. If the CLI itself asks for
  confirmation (`confirmation required: re-run with --yes`), the result is the same.
- **Command words first, in full.** `args` must start with the complete command path, as
  `arcane_cli_help` lists it, before any flag. Aliases, abbreviations and flags placed between command words
  are rejected, so the command the CLI runs is always the one the policy checked.
- **Read-only mode** (`ARCANE_MCP_READONLY=true`): an explicit allowlist of `list/get/status/updates/
  sizes/usage/history/summary/image/me/test/doctor/version/...` commands, plus `--help`.
  Anything else is denied by default.
- **Self-protection:** mutating commands aimed at the MCP server's own deployment (`SELF_PROJECT`,
  `SELF_CONTAINERS`, or its own container id, in `SELF_ENV`) return `{ok:false, self_target:true}` and run
  nothing, because restarting the server drops the call that asked for it. Covered: `containers
  update|redeploy|restart|stop|kill|delete|pause|edit`, `projects redeploy|down|up|pull|restart|destroy|upgrade|
  archive|build`, plus `system containers stop` and `updater run`. They only run with `confirm=true` **and**
  `allow_self=true`.
- **Rejected flags:** `--config`/`-c` (the server owns the CLI config), `--env` (use `env_id`), and
  local-file flags (`--file`/`-f`, `--env-file`, `--dockerfile-inline`, `--ssh-key`, `--signing-key`, `--credentials-file`, ...), in every spelling (`-f path`,
  `-f=path`, `-fpath`). Bundled short flags (`-yf`) and control characters are rejected too.
- **Compose edits** go through `arcane_project_compose` instead of `projects update -f`. The caller sends
  content, and the server writes it to its own private temp file and uploads exactly that. A local-file flag
  could upload anything in the container (e.g. the CLI config holding the API key), so those stay rejected.
  The content must parse as compose YAML with `services`. Writes need `confirm=true` (after a diff) and are
  blocked in read-only mode. Content containing `[REDACTED]` is refused, so a value hidden on read can't be
  written back over the real one. Project `.env` files (secrets) are never returned or written: Arcane's
  compose endpoint includes `envContent`, which the redactor withholds. The read only reports the names of
  `.env` variables still set to `CHANGE_ME`, or required by the compose file (`${VAR:?message}`) but missing from the `.env` (`env_unfilled`). A write that *adds* a host-level setting
  (`privileged`, `pid`/`userns_mode`/`cgroup: host`, `cap_add` of `SYS_ADMIN`/`ALL`/..., an unconfined
  `security_opt`, a bind mount of the Docker socket, `/` or a system path, a relative path that climbs out of
  the project directory with `..`, a raw disk or memory device (`/dev/sda`, `/dev/mem`, block
  `device_cgroup_rules`), a secret/config `file:`, `env_file` or build context on a system path, `include`,
  `extends` from another file, or `extends` of a service that has one of these) is refused even with
  `confirm=true`; variables are resolved from the project's `.env` server-side, and a setting whose value can't
  be resolved (an unknown variable, or variable syntax the server doesn't understand) counts as risky. Stacks
  that already have such a setting stay editable, but the image (other than its tag), build, command,
  entrypoint, user, working directory and environment of a service that has one can't be changed through MCP.
- **Project creation** goes through `arcane_project_create` instead of `projects create -f/--env-file`, with the
  same private-temp-file upload. The `.env` it uploads is generated by the server. The caller may fill
  non-secret settings (`env_values`), but a key whose name looks like a credential (PASSWORD, TOKEN, SECRET,
  API_KEY, `*_KEY`, AUTH, SALT, ...) or a value the redactor would hide is refused, and such variables are always
  `CHANGE_ME`. The user fills those in the Arcane UI before `projects up`. A compose file with any of the host-level
  settings listed above is refused.
- **Templates** are saved through `arcane_template_save` instead of `templates create|update --file/--env-file`,
  with the same private-temp-file upload and generated `.env` (credentials always `CHANGE_ME`, so a template never
  carries a secret). `arcane_template_deploy` reuses `arcane_project_create`'s checks, and copies only the template's
  non-secret defaults. `templates delete`, `templates update`, `templates fetch` and the registry update/delete
  commands ask first through `arcane_run`; `templates default save` is left to the Arcane UI.
- **Inline content:** `containers edit|create --file`, `projects workspace update --file` and `images build
  --dockerfile-inline` read a local file, so `arcane_run` refuses them and points to `arcane_container_edit`,
  `arcane_container_create`, `arcane_project_file` and `arcane_image_build`. Those take the content, check it and
  write it to a private temp file (0700 directory, 0600 file, removed afterwards) for exactly one CLI call. Each
  previews first and needs `confirm=true`, is blocked in read-only mode, and refuses privileged mode, dangerous
  capabilities and mounts of the Docker socket or system paths that it would add, credential values (use
  `CHANGE_ME`), `[REDACTED]` values and `.env` files. A container that already has such a setting keeps it, but its
  image (other than the tag), command, entrypoint, user and working directory can't be changed through MCP.
- **Env copy and container conversion** (`arcane_env_copy`, `arcane_container_convert`, `arcane_container_cutover`,
  [`envcopy.py`](src/arcane_mcp/envcopy.py)) handle real credential values, so values never leave the server:
  results are built from variable names and fixed text, the CLI output of a write is never returned, errors go
  through a redactor seeded with every value read in that call, and a final check withholds any result or audit
  record that would still contain one (4+ characters). This server's own project and containers can't be a source
  or target, a value equal to one of its own credentials is never copied, and a value a `.env` can't hold exactly
  (newlines, or `$`/quotes/backslashes mixed) is skipped and named. Each previews first and needs `confirm=true`,
  is blocked in read-only mode, and `ENV_COPY_ENABLED=false` removes all three (and `arcane_project_migrate`,
  which reads and writes `.env` files the same way).
- **Approval forms** ([`approvals.py`](src/arcane_mcp/approvals.py)): on clients that declare MCP form
  elicitation, `confirm=true` no longer runs a confirm-marked write by itself. The server re-runs the preview and
  shows the user a form; only their accept runs it. Deletes ask for the target's name to be typed. See
  [approval forms](#approval-forms).
- **Secrets:** the API key is written to a `0600` CLI config file on a tmpfs and passed with
  `--config`. The CLI child process gets a minimal environment (no key, no MCP token). All tool
  output and audit lines go through a redactor ([`audit.py`](src/arcane_mcp/audit.py)) that removes the key,
  the MCP token, and credentials found by key name or by value, anywhere in the (recursively walked) JSON,
  in env arrays, labels, `cmd`/`entrypoint` arrays and compose YAML:
  - secret-named keys and `KEY=value` / `KEY: value` lines (`*_TOKEN`, `*_KEY`, `*_SECRET`, `*_PASSWORD`,
    `*_PASS`, `*_PWD`, `*_DSN`, ...), and label keys like traefik's `*.basicauth.users`;
  - URL userinfo in any scheme (`postgresql://user:[REDACTED]@db`, `redis://:[REDACTED]@cache`, `mongodb+srv://...`);
  - credential query parameters (`?token=`, `password=`, `key=`, `secret=`, `apikey=`, `access_token=`, `sig=`);
  - `Authorization: Bearer|Basic ...` and `X-Api-Key:`;
  - token shapes: GitHub `ghp_…`/`github_pat_…`, `sk-…`, AWS `AKIA…`, GitLab `glpat-…`, Slack `xox…`, JWTs,
    PEM private keys, and htpasswd hashes (`$apr1$`, bcrypt, ...);
  - values of credential flags in the echoed command and the audit log's `argv` (`--token`, `--password`,
    `--signing-key-passphrase`, `--secret-access-key`, `--recovery-key`, ..., and `--value` with
    `variables create|update` or `secrets create|update` when they name a secret). An allowed value still
    reaches Arcane; it just isn't logged.

  `${VAR}` placeholders are left alone, so compose files stay readable.
- **Global cleanup:** every response drops `$schema` (it leaks Arcane's internal URL) and `grandTotalItems: 0`,
  and timestamps are normalised to UTC `YYYY-MM-DDTHH:MM:SSZ`.

Note that `--force` on `containers delete` / `volumes delete` also means "remove even if running or in use".
Because it's always stripped, Claude has to stop a container before deleting it. That's deliberate.

### Approval forms

> [!WARNING]
> **Known issue: approval forms are off by default for now.** With a client that also shows its own
> tool-permission prompt (Claude Code), every confirmed write asks twice: the client's prompt, then the form.
> The client's per-call timeout (about 60s) includes the time the user takes on both. When several writes
> are pending at once, the prompts queue up, the calls time out, and their forms disappear unanswered or never
> appear. A form can also be shown a second time without explanation when the retry's answer doesn't match the
> recorded question, and the audit log doesn't yet record when a form was shown or an answer was rejected. Until
> that's fixed, the default is `APPROVAL_FORMS=off` (ask in chat, then `confirm=true`). Set `auto` or
> `required` to opt in. Filling `.env` values (the settings form and the one-time secrets page) is a separate
> setting, `ENV_FILL_FORMS`, and stays on.

MCP clients that support [elicitation](https://modelcontextprotocol.io/specification/draft/client/elicitation)
let a server ask the user directly. This server uses it so that the **user**, not the model, approves changes:

- **Confirm-marked writes** (everything that returns `needs_confirmation`, in `arcane_run` and every write tool):
  `confirm=false` previews as before (plus `approval: "form"`); `confirm=true` re-runs the preview and shows a
  form with the command or target, the environment and a one-line summary (diff line counts, names; never log
  or file text). The change runs only on the user's accept. `projects destroy`, `images|volumes|containers
  remove`, `templates delete` and `arcane_container_cutover` ask for the target's name to be typed. A no, a
  wrong name or a closed form returns `declined: true` and changes nothing. Both transports work: the
  2026-07-28 input-required retry (the question's digest rides the SDK-sealed `request_state`, so an answer
  only counts for the exact question shown) and the older mid-call `elicitation/create`.
- **Fallback** (`APPROVAL_FORMS=auto`): clients that don't declare form elicitation keep the
  `needs_confirmation` -> ask in chat -> `confirm=true` flow, because many MCP clients have no forms yet and
  `required` would make every change UI-only for them. Set `required` if your clients all have forms.
- **Filling `.env` values** (`arcane_env_fill`, controlled by `ENV_FILL_FORMS`, not `APPROVAL_FORMS`): non-secret settings in a form; secrets never in a form (the
  spec forbids it) but on a one-time page this server serves at `PUBLIC_URL/env-entry/<token>`. The token is
  32 random bytes, stored only as a hash, works once (used up before the write), expires after
  `SECRET_LINK_TTL_S`, is never in a tool result, the audit log or the access log, and behind Cloudflare Access
  only works for the person who asked. The page sends no scripts, `no-store`, a `same-origin` referrer policy (with `no-referrer` browsers send `Origin: null` on the POST), a strict CSP and
  checks `Origin`. In bearer-token mode the token in the path is the credential (a browser can't send the MCP
  token); in Access mode the Access application must cover `/env-entry/` too (it does if it covers the whole
  hostname). **In bearer-token mode a link is not tied to a person:** anyone who sees an unused, unexpired link can submit it once, so prefer Access mode for this page. A requested name that already holds a value is marked on the page (and in the prompt) as one a typed value replaces. The write reads the `.env`, merges the values in and writes the whole file back, so an edit made to the same `.env` in the Arcane UI during that moment can be lost; the result re-reads the file and lists any key it couldn't verify (`not_verified`). Without URL elicitation or `PUBLIC_URL`, the result links the project in the Arcane UI.
- **Global secrets** (`arcane_global_secret`) use the same page, links and limits. The value goes to Arcane's API in the
  request body, never as an `arcane-cli` argument, and Arcane's own error text is not passed on. The Arcane API key
  needs `variables:read`, `variables:create` and `variables:update`.

Some agent clients answer forms automatically; with those, the form is no better than `confirm=true`. See
[SECURITY.md](SECURITY.md).

## How the CLI is authenticated

The arcane-cli has **no documented environment variables** for the server URL or API key
([config docs](https://getarcane.app/docs/reference/cli/config)). It reads a YAML file
(`~/.config/arcanecli.yml` by default) with `server_url`, `api_key` and `default_environment`, and
takes `--config <path>`. When an `api_key` is set, the CLI ignores saved sessions and sends it as
`X-Api-Key`. At startup, arcane-cli-mcp writes `$ARCANE_MCP_STATE_DIR/arcanecli.yml` (default
`/tmp/arcane-cli-mcp`, a tmpfs in the compose file) from `ARCANE_URL` / `ARCANE_API_KEY` and passes
`--config` on every call.

## Configuration

| Var | Purpose | Default |
|---|---|---|
| `ARCANE_URL` | Arcane URL as seen from the container | **required** |
| `ARCANE_API_KEY` | API key for a scoped, non-admin user | **required** (or `ARCANE_API_KEY_FILE`) |
| `ARCANE_API_KEY_FILE` | Read the key from a file (Docker secret) | – |
| `ARCANE_DEFAULT_ENV` | Default environment id | `0` |
| `MCP_HOST` / `MCP_PORT` | Listen address | `0.0.0.0` / `8080` |
| `MCP_PATH` | MCP endpoint path | `/mcp` |
| `MCP_AUTH_TOKEN` | Required `Authorization: Bearer` token, at least 24 characters (the `.env.example` placeholder is refused). In Cloudflare Access mode it is ignored unless `MCP_AUTH_TOKEN_WITH_ACCESS=true` (see [dual mode](#access--lan-bearer-dual-mode)). In HTTP mode the server won't start unless this or Cloudflare Access is set. | – |
| `MCP_AUTH_TOKEN_WITH_ACCESS` | Dual mode: in Cloudflare Access mode, also accept `Authorization: Bearer <MCP_AUTH_TOKEN>` on requests that carry **no** Access header (a request with a bad Access JWT is still refused). Needs Access and `MCP_AUTH_TOKEN`; the token gets the same length and placeholder checks as in bearer mode | `false` |
| `MCP_AUTH_TOKEN_USER` | Dual mode: label for bearer callers, recorded as `user` = `token:<label>` in the audit log (letters, digits, `.`, `_`, `-`) | `bearer-token` |
| `MCP_AUTH_TOKEN_READONLY` | Dual mode: bearer callers run in read-only mode; Access callers keep whatever `ARCANE_MCP_READONLY` says | `false` |
| `ALLOW_NO_AUTH` | Start in HTTP mode with no authentication (only behind something that already authenticates every request) | `false` |
| `CF_ACCESS_TEAM_DOMAIN` / `CF_ACCESS_AUD` | Cloudflare Access mode: every MCP request must carry a valid `Cf-Access-Jwt-Assertion` JWT for this team and application AUD tag (see [Connect Claude](#claudeai-custom-connector)). Set both or neither. | – |
| `ARCANE_MCP_READONLY` | Only allow read-only commands | `false` |
| `MAX_OUTPUT_CHARS` | Truncation limit for tool results | `40000` |
| `DEFAULT_TIMEOUT_S` / `LONG_TIMEOUT_S` | Normal / streaming-op timeouts | `120` / `1800` |
| `UPDATE_STALE_MINUTES` | The update review (`arcane_check` and `arcane_updates_board`) marks an "update available" flag as unverified when Arcane last checked it longer ago than this, and offers a re-check | `60` |
| `UPDATE_HEALTH_TIMEOUT_S` | `arcane_update_sequence`: how long to wait for each item to be running (and healthy, if it has a healthcheck) after its update before stopping | `120` |
| `AUDIT_LOG_PATH` | JSONL audit log (empty disables the file; stdout always gets it) | `/data/audit.log` |
| `LOGS_ENABLED` | Register the `arcane_logs` tool. Log text can hold secrets that redaction can't recognise, so turn it off if that's a concern | `true` |
| `LOGS_EXCLUDE` | Comma-separated container names `arcane_logs` must never read (e.g. auth proxies, password managers, databases) | – |
| `UI_ENABLED` | Render the boards as interactive views (MCP Apps) in hosts that support them. `false` keeps the same read-only board tools but registers them without a view, so every host shows the text answer | `true` |
| `SKILLS_ENABLED` | Serve the playbooks as MCP skills (`io.modelcontextprotocol/skills`: `skills/list`, `skills/get` and `skill://` resources) in hosts that support it. `false` leaves the extension out; `arcane_playbook` and the prompts stay either way | `true` |
| `TASKS_ENABLED` | Run long commands (redeploys, builds, pulls, scans, syncs) and `arcane_image_build` as background [MCP tasks](#background-tasks-mcp-tasks) for clients that support them. `false` keeps every call synchronous | `true` |
| `TASKS_TTL_S` | How long a background task and its result can be polled, counted from when it started (keep it above `LONG_TIMEOUT_S`) | `7200` |
| `ENV_COPY_ENABLED` | Offer `arcane_env_copy`, `arcane_container_convert`, `arcane_container_cutover` and `arcane_project_migrate`, which move real env values between projects and containers server-side (the agent sees names only). `false` leaves them out | `true` |
| `APPROVAL_FORMS` | `auto`: confirm-marked writes are approved in a form where the client supports MCP form elicitation, with `confirm=true` elsewhere. `required`: a form or nothing (clients without forms can preview but not apply). `off`: `confirm=true` everywhere. Defaults to `off` for now because of a known issue (see [Approval forms](#approval-forms)) | `off` |
| `ENV_FILL_FORMS` | `arcane_env_fill` forms, independent of `APPROVAL_FORMS`: `auto`: non-secret settings in a form and secrets on the one-time `/env-entry/` page (needs `PUBLIC_URL`) where the client supports them. `required`: forms or nothing (settings are refused, fill them in the Arcane UI). `off`: settings are asked in chat and confirmed with `confirm=true`, secrets go to the Arcane UI | `auto` |
| `PUBLIC_URL` | This server's own public base URL (the tunnel hostname, e.g. `https://arcane-mcp.example.com`; not Arcane's own URL, which is `ARCANE_UI_URL`). Turns on the one-time secret-entry pages of `arcane_env_fill` and `arcane_global_secret` (served at `/env-entry/…`); unset, secrets are filled in the Arcane UI | – |
| `SECRET_LINK_TTL_S` | How long a one-time secret-entry link stays valid | `600` |
| `ARCANE_UI_URL` | Where people open Arcane in a browser, for `fill_in_ui` links | `ARCANE_URL` |
| `DOCS_ENABLED` | Register the `arcane_docs` tool (it contacts only `api.github.com` and `raw.githubusercontent.com`) | `true` |
| `DOCS_CACHE_TTL_S` | How long the docs page list is cached before GitHub is asked again | `3600` |
| `DOCS_REPO` / `DOCS_REF` | Upstream docs repository and branch, tag or commit to read (pin `DOCS_REF` to freeze the docs) | `getarcaneapp/website` / `main` |
| `GITHUB_TOKEN` | Optional. Raises GitHub's 60 requests/hour unauthenticated limit for the docs lookup; no scopes needed | – |
| `ARCANE_VERIFY_TLS` | TLS verification for `arcane_api_get` | `true` |
| `SELF_PROJECT` | The MCP server's own Arcane project, protected from restart/stop (empty disables) | `arcane-cli-mcp` |
| `SELF_CONTAINERS` | Comma-separated container names also protected (e.g. the tunnel sidecar) | `arcane-cli-mcp,arcane-cli-mcp-tunnel` |
| `SELF_ENV` | Environment the MCP server runs in | `ARCANE_DEFAULT_ENV` |
| `ARCANE_CLI_PATH_V2` / `ARCANE_CLI_PATH_V3` | The `arcane-cli` for Arcane v2 / v3 servers (see [Arcane v2 and v3](#arcane-v2-and-v3)). Set by the image; for local dev they default to `arcane-cli-v2` / `arcane-cli-v3` on `PATH` | – |
| `ARCANE_CLI_PATH` | A single `arcane-cli`, used when it is the only one: its own `--version` says which Arcane major it serves | `arcane-cli` on `PATH` |
| `ARCANE_CLI_GENERATION` | `auto` asks the Arcane server which major it runs; `2` or `3` pins it (no probe) | `auto` |
| `ARCANE_MCP_STATE_DIR` | Set by the image (`/tmp/arcane-cli-mcp`); override for local dev. Holds the CLI config and short-lived copies of `.env` files, so keep it on a tmpfs: the server logs a warning at startup when it isn't | – |

`/healthz` (unauthenticated) runs `arcane-cli doctor --json`, caches the result for 60s, and returns 200 or 503.

## 1. Create a scoped Arcane user and API key

Don't give Claude an admin key.

1. In Arcane, open **Settings → Roles & Permissions** and create a role, e.g. `claude-operator`.
   Grant it only what you want Claude to do: read access to environments, containers, projects,
   images, volumes, networks, activities and vulnerabilities, plus write access to the operations you
   want it to perform (container update/restart, project up/down/redeploy, image pull, GitOps sync,
   prune...). Leave out user, role, settings, OIDC and backup permissions.
   For a look-but-don't-touch setup, grant read-only permissions *and* set `ARCANE_MCP_READONLY=true`.
2. Create a user (e.g. `claude`) and assign it that role (optionally only on specific environments).
3. Sign in as that user, open **Settings → API Keys**, and create a key. Copy it now, because it's shown once.

   Alternative: an admin can mint a permission-scoped key directly, with no extra user. Each grant
   is `resource:action[:envId]`, and a key can't exceed its creator's permissions. Run this from your
   own machine (it's deliberately blocked through MCP):

   ```bash
   arcane-cli admin api-keys create claude-mcp --description "arcane-cli-mcp" -p <resource:action> -p <resource:action:envId>
   ```

   Run `arcane-cli admin api-keys create --help` and `arcane-cli admin roles permissions` to see the available permission names.
4. Check it: `ARCANE_URL=... ARCANE_API_KEY=... arcane-cli-mcp --transport stdio` and call `arcane_run`
   with `["auth","me"]`, or just watch `/healthz` after starting the container.

The Arcane role is the real security boundary. This server's policy layer is defence in depth on top of it.

## 2. Run with Docker Compose

```bash
cp .env.example .env    # fill in ARCANE_URL, ARCANE_API_KEY, MCP_AUTH_TOKEN
```

```bash
openssl rand -hex 32    # a good MCP_AUTH_TOKEN
```

```bash
mkdir -p data && sudo chown 99:100 data   # the container runs as 99:100 (Unraid nobody:users)
```

```bash
docker compose up -d --build
```

```bash
curl -s localhost:8080/healthz
```

The compose file runs the container with a read-only root filesystem, a tmpfs `/tmp` (where the CLI
config with the key lives), no capabilities, and `no-new-privileges`.

## 3. Deploy on Unraid

Either use the compose file with the Compose Manager plugin, or add a container by hand
(**Docker → Add Container**):

| Field | Value |
|---|---|
| Repository | `arcane-cli-mcp:latest` (build it on the server: `docker build -t arcane-cli-mcp:latest .` from a clone in `/mnt/user/appdata/arcane-cli-mcp-src`), or your registry image |
| Network | `bridge` (or the custom network Arcane is on) |
| Port | container `8080` → host `8080` (or any free port) |
| Path | container `/data` → host `/mnt/user/appdata/arcane-cli-mcp` (audit log) |
| Variables | `ARCANE_URL`, `ARCANE_API_KEY`, `MCP_AUTH_TOKEN`, optionally `ARCANE_DEFAULT_ENV`, `ARCANE_MCP_READONLY` |
| Extra parameters | `--read-only --tmpfs /tmp:mode=1777,size=16m --cap-drop ALL --security-opt no-new-privileges:true` |

The image runs as `99:100` (`nobody:users`), so appdata permissions work as usual. The Docker
`HEALTHCHECK` shows up as healthy/unhealthy in the Unraid UI. If Arcane runs on the same Unraid
box, `ARCANE_URL` is usually `http://<unraid-ip>:3552` (or the container name if both containers
share a custom network).

## 3b. Deploy as an Arcane project

GitHub Actions ([`.github/workflows/image.yml`](.github/workflows/image.yml)) runs the tests and pushes
`ghcr.io/joshnewman17/arcane-cli-mcp:latest` (amd64 + arm64) on every push to `main`. It also rebuilds every
Monday without cache, applying Debian security updates on top of the base image; **Actions → test-and-publish →
Run workflow** does the same on demand. Arcane pulls that image, so nothing is built on the host.

1. **Registry access:** under **Customization → Container Registries → ghcr.io**, the token must be a
   **classic** PAT with **`read:packages`**. GHCR doesn't accept fine-grained tokens, and a token with
   only `repo` passes Arcane's Test button but every private pull fails with `denied`.
2. **Create the project** in the Arcane UI (**Projects → Create**), named `arcane-cli-mcp`. The example below
   is a hardened pattern: the server sits on an isolated network (here a macvlan/VLAN network called `dmz`)
   with static IPs and **no published ports**, reached only through its own `cloudflared` sidecar, with
   Cloudflare Access in front. Replace the network name, addresses and DNS server with your own, or drop the
   `networks`/`dns` keys and publish a port instead if you use a reverse proxy.

   ```yaml
   services:
     arcane-cli-mcp:
       image: ghcr.io/joshnewman17/arcane-cli-mcp:latest
       container_name: arcane-cli-mcp
       restart: unless-stopped
       dns: [192.168.50.1]
       environment:
         ARCANE_URL: ${ARCANE_URL:?set ARCANE_URL in .env}
         ARCANE_API_KEY: ${ARCANE_API_KEY:?set ARCANE_API_KEY in .env}
         CF_ACCESS_TEAM_DOMAIN: ${CF_ACCESS_TEAM_DOMAIN:?set CF_ACCESS_TEAM_DOMAIN in .env}
         CF_ACCESS_AUD: ${CF_ACCESS_AUD:?set CF_ACCESS_AUD in .env}
         AUDIT_LOG_PATH: /data/audit.log
         TZ: ${TZ:-UTC}
       volumes:
         - data:/data
       tmpfs:
         - /tmp:mode=1777,size=16m
       read_only: true
       security_opt:
         - no-new-privileges:true
       cap_drop:
         - ALL
       networks:
         dmz:
           ipv4_address: 192.168.50.10

     cloudflared:
       image: cloudflare/cloudflared:latest
       container_name: arcane-cli-mcp-tunnel
       restart: unless-stopped
       command: tunnel run
       environment:
         TUNNEL_TOKEN: ${TUNNEL_TOKEN:?set TUNNEL_TOKEN in .env}
         TZ: ${TZ:-UTC}
       dns: [192.168.50.1]
       depends_on: [arcane-cli-mcp]
       networks:
         dmz:
           ipv4_address: 192.168.50.11

   networks:
     dmz:
       external: true

   volumes:
     data:
   ```

   Its **.env** in Arcane (values are substituted into the compose file; a missing one fails the deploy with a clear message):

   ```
   ARCANE_URL=http://<arcane-host>:3552
   ARCANE_API_KEY=<scoped Arcane API key>
   CF_ACCESS_TEAM_DOMAIN=<team>.cloudflareaccess.com
   CF_ACCESS_AUD=<Access application AUD tag>
   TUNNEL_TOKEN=<tunnel connector token>
   TZ=<your time zone, e.g. Europe/London>
   ```

   Each value goes only to the container that needs it, so the tunnel token never reaches the MCP server.
   (`projects create -f` is blocked through arcane-cli-mcp because it reads a local file, so this step happens in the UI.)
3. **Firewall:** if the MCP server sits on an isolated network, allow only its IP to reach Arcane's host on TCP
   `3552`, placed above any rule that blocks that network from your private networks.
4. Start it, through arcane-cli-mcp or the UI: `projects up arcane-cli-mcp`. The container's healthcheck runs
   `arcane-cli doctor` against Arcane.
5. **Updates:** after CI publishes a new image, run `projects redeploy arcane-cli-mcp`, which pulls `:latest`
   and recreates the container. Arcane's image-update checks also flag it, and auto-update can pick it up
   if you've enabled it for the container.

## 4. Connect Claude

### claude.ai custom connector

claude.ai connects from Anthropic's cloud, so the server must be reachable over **public HTTPS**,
e.g. through a reverse proxy (SWAG/NPM/Caddy/Traefik) or a Cloudflare Tunnel pointing at
`http://<unraid-ip>:8080`. Then **Settings → Connectors → Add custom connector** with URL
`https://mcp.example.com/mcp`.

Authentication has two modes:

- **Cloudflare Access (recommended for claude.ai).** Put the hostname behind an Access self-hosted application
  with **Managed OAuth** (`oauth_configuration.enabled`, plus Dynamic Client Registration allowing
  `https://claude.ai/api/mcp/auth_callback` and `https://claude.com/api/mcp/auth_callback`). Claude signs in
  through Access, and Access forwards a signed JWT in `Cf-Access-Jwt-Assertion`. Set
  `CF_ACCESS_TEAM_DOMAIN` (e.g. `myteam` or `myteam.cloudflareaccess.com`) and `CF_ACCESS_AUD` (the
  application's AUD tag). The server then verifies every request's JWT signature (against
  `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`), audience, issuer and expiry, which is what
  [Cloudflare requires](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/)
  for MCP servers behind Managed OAuth. Requests that skip Access, e.g. from a neighbour on the same network,
  get a 401. The caller's email is recorded as `user` in every audit entry.
- **Bearer token.** For clients that can send a static header (Claude Code, MCP Inspector):
  `Authorization: Bearer $MCP_AUTH_TOKEN`.

Never expose this server to the internet without one of these. It can stop and delete your containers.

#### Access + LAN bearer (dual mode)

Access mode normally ignores `MCP_AUTH_TOKEN`. To keep claude.ai on Cloudflare Access and also let an agent on
your own network (for example a self-hosted agent on another Docker host) call the container directly, set
`MCP_AUTH_TOKEN_WITH_ACCESS=true` next to `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD` and `MCP_AUTH_TOKEN`:

| Request | Result |
|---|---|
| Valid `Cf-Access-Jwt-Assertion` | Accepted, audited as the Access email (as in Access mode) |
| Invalid, expired or empty `Cf-Access-Jwt-Assertion`, with or without a bearer token | 401: there is no fallback to the token |
| No Access header, valid `Authorization: Bearer <MCP_AUTH_TOKEN>` | Accepted, audited as `token:<MCP_AUTH_TOKEN_USER>` |
| No Access header, wrong or missing bearer token | 401 |
| `/env-entry/` secret page | Needs the Access login, as in Access mode; bearer callers get no secret links and are pointed to the Arcane UI |
| `/healthz` | Unauthenticated, as always |

- **On the LAN path the token is the only protection.** Internet traffic still has to pass Cloudflare Access at
  the edge, but anything that can reach the container's port with the token has full use of the server. Keep the
  port off the internet, generate the token with `openssl rand -hex 32`, and limit who can reach the port.
- **For agents, set `MCP_AUTH_TOKEN_READONLY=true`** so bearer calls can only read (every write tool, `arcane_run`
  writes, background tasks and approval forms included), and consider a separate, more limited Arcane API key
  for the deployment the agent uses. The Arcane role stays the real boundary.
- **Telling callers apart.** Every audit entry carries `user`: the Access email for people, `token:hermes` (with
  `MCP_AUTH_TOKEN_USER=hermes`) for the agent. Background tasks are bound to that same value.
- Clients can't claim an identity or switch read-only mode off: the server strips every `x-arcane-cli-mcp-*`
  header from incoming requests and sets its own after checking the credential.

Point the agent at `http://<host>:8080/mcp` with the header `Authorization: Bearer <token>`.

### Interactive screens (MCP Apps)

Six tools carry an [MCP Apps](https://modelcontextprotocol.io/extensions/apps/overview) view, each a
single self-contained HTML page in [`ui/`](src/arcane_mcp/ui/) (shared styles and bridge code are inlined
at load time by `load_view`, so there is no build step):

| Tool | View | What you can do in it |
| --- | --- | --- |
| `arcane_status_board` | `ui://arcane-cli-mcp/status-board.html` | Board of environments, projects and containers. Leads with what needs a look (stopped projects count too) and hides the healthy rest behind "Show all"; a text box narrows it by project, container or image. Called with a filter, it opens on every match, image included, and lists environments without a match in one line. |
| `arcane_updates_board` | `ui://arcane-cli-mcp/updates-board.html` | Filter All / Risky (high) / Errors, text filter, sortable table; a row expands to its blockers, last failure, re-check and backup steps, and its command. Risk levels are labelled "heuristic". |
| `arcane_vuln_board` | `ui://arcane-cli-mcp/vuln-board.html` | Headline is critical/high in running images (all images second). Severity filter, "running only", a project picker, sortable images; click an image for its CVE table (with "fix available") and next-step commands. |
| `arcane_patch_board` | `ui://arcane-cli-mcp/patch-board.html` | Tabs: Overview (job, mode, prerequisites, settings, the "run now" command), Failures (one box per cause with advice and images), Deployments (Agent, Workload, Previous image, Target image, Status, with agent and status pickers and Arcane's empty-state reason; a row expands to its id, error and the decisions Arcane accepts), Targets and History. "All agents" reloads it with every agent's deployments. |
| `arcane_disk_board` | `ui://arcane-cli-mcp/disk-board.html` | Headline is what's worth reviewing (Arcane's own volumes are counted apart as kept). Size bars per volume, "candidates only", sort by size, "Who uses this?" per volume. Arcane's own `arcane-*` volumes (backups, scan caches) are never offered for deletion, and the "delete all unused volumes" command warns that it would remove them. |
| `arcane_project_view` | `ui://arcane-cli-mcp/project-view.html` | Expandable containers of one project, "Recent logs" per container with a client-side line filter. |

Hosts that support MCP Apps render them; they follow the host's light or dark theme and fit a phone: on narrow
screens tables become stacked cards with a sort menu, touch targets are at least 44px, fullscreen respects the
safe areas, and each card shows how old its data is.
Claude Code and other text-only clients get the same information as text, so every tool is useful without
the view. Set `UI_ENABLED=false` to turn the views off everywhere (the tools stay; on by default).
A board asked with `project` or `container` says so at the top, with a "Show everything" button, and Refresh
keeps the filter. The views are read-only by design:

- A view loads nothing from the network, writes all Arcane data as plain text (never as HTML), and may only
  call **its own tool**. Refresh and every drill-down are just extra arguments to that tool (`image`,
  `volume`, `container`, `tail`), which has no `confirm` or `allow_self` parameter.
- Where a screen suggests an action it shows a **hand-off**: a button with the action's name ("Update SearXNG",
  "Delete volume X"), marked "routine" or "asks first" using the same policy `arcane_run` applies. Where the host
  accepts messages from views (MCP Apps `ui/message`), clicking it posts "Please run this from the Arcane board:
  <command>" into the chat as if you had typed it; the command itself sits behind "Show command" (with Copy).
  The view runs nothing: Claude receives the message like any other and calls `arcane_run`, so the server's
  policy and confirmation rules apply unchanged, and commands that ask first still ask first (the message also
  tells Claude to check with you). The view can't approve anything. Without host support, for templates that need
  your input (the "ignore this CVE" command needs a reason) and for blocked commands, the command is shown as
  text with a Copy button to paste into chat instead. For this MCP server's own project and containers the view
  says to use the Arcane UI.
- Everything the screens run goes through `CliRunner` (or the log collector), restricted to read-only
  commands, so redaction, audit logging and output caps apply as for `arcane_run`.

To try one, ask Claude something like "show me the Arcane status board" or "let me go through my pending updates" in
claude.ai, the desktop app or the mobile apps with this connector enabled.

#### Text or board

A host that supports MCP Apps shows the card on **every** call of a tool that is linked to a view, and the spec gives
a server no way to skip it for one call. So the boards are separate from the everyday lookup: `arcane_check` has the
same data and no view.

| You ask or do | Claude is told to use |
| --- | --- |
| "Is Frigate up?", "what version of Immich am I on?" | `arcane_check` with `what="status"` and the app's name |
| "What needs updating?", "anything vulnerable?" | `arcane_check` |
| A check before, during or after an update, migration or cleanup | `arcane_check` |
| A scheduled or unattended agent | `arcane_check`, with `format="json"` to act on fields |
| "Show me the status board", "open the vulnerability board" | the board |
| "Let me go through my pending updates" | the board |

This is guidance in the tool descriptions, the server instructions and the playbooks; the model still makes the choice.
`UI_ENABLED=false` is the hard switch.

### Background tasks (MCP tasks)

Long commands can take minutes, and a tunnel such as Cloudflare's cuts a response that sends nothing for
about 100 seconds, so the agent used to see "timed out, may still be running in Arcane" while the job carried
on. For clients that declare the [tasks extension](https://modelcontextprotocol.io/extensions/tasks/overview)
(`io.modelcontextprotocol/tasks`, 2026-07-28 protocol), the slow calls now return a task right away and the
client polls `tasks/get` until the job is done:

- `arcane_run` with a long-running command: `projects up|redeploy|pull|build|upgrade|copy|move|run-job`,
  `images pull|build`, `containers update|redeploy`, `updater run`, `gitops sync`, `system prune`,
  `images vulnerabilities scan`, `podman autoupdate` (`policy.LONG_RUNNING`).
- `arcane_image_build`.
- `arcane_patch_image` (the whole batch is one task; with `wait=true` it holds each image's result), and `arcane_patch_deployment` for approve and rollback.

A call only becomes a task after every check has passed: the command policy, read-only mode,
`needs_confirmation` / `confirm=true`, the self-target guard and argument validation all answer inline,
exactly as before, and nothing is started. With [approval forms](#approval-forms), the form is answered first and the task starts only after the user approves it; a no, or `approval: "unavailable"`, comes back inline with no task. The task's result is the same tool result the synchronous call
returns (redacted and size-capped), under `result` in `tasks/get`. `tasks/cancel` stops the arcane-cli process;
Arcane may still finish work it had already started on its side, and the task says so. Every other tool, every
client without the extension and older protocol versions keep the synchronous answer.

Tasks are bound to the caller: in Cloudflare Access mode a task id only answers for the verified email that
started it (anyone else gets "unknown task"); with a bearer token there is one caller (in dual mode,
`token:<MCP_AUTH_TOKEN_USER>`). Task records live in
`tasks.sqlite3` under `ARCANE_MCP_STATE_DIR` (mode 0600) and expire after `TASKS_TTL_S`. If the server restarts
mid-job (for example, it redeployed itself with `allow_self`), the task reports that its result was lost
instead of hanging. At most four tasks run at once; a fifth long call runs synchronously.
Turn it all off with `TASKS_ENABLED=false`.

### Claude Code (local)

Over HTTP:

```bash
claude mcp add --transport http arcane https://mcp.example.com/mcp --header "Authorization: Bearer $MCP_AUTH_TOKEN"
```

Or over stdio from a checkout (needs `arcane-cli` on PATH):

```bash
claude mcp add arcane --env ARCANE_URL=http://192.168.1.10:3552 --env ARCANE_API_KEY=arc_... --env AUDIT_LOG_PATH=./audit.log -- uv run --directory /path/to/arcane-cli-mcp arcane-cli-mcp --transport stdio
```

In stdio mode, logs and audit lines go to stderr so stdout stays clean for the protocol.

## Skills

[`skills/`](skills/) holds Claude skills that encode safe workflows on top of the tools:

| Skill | Use |
|---|---|
| [`arcane-safe-updates`](skills/arcane-safe-updates/SKILL.md) | Find image updates, update one container at a time, verify health + activities |
| [`arcane-project-triage`](skills/arcane-project-triage/SKILL.md) | Diagnose a broken stack, propose a fix, redeploy only after confirmation |
| [`arcane-vuln-review`](skills/arcane-vuln-review/SKILL.md) | Prioritise critical/high CVEs, recommend update/accept/ignore |
| [`arcane-image-patching`](skills/arcane-image-patching/SKILL.md) | Scheduled Image Patching: check prerequisites, explain failures by cause, recommend exclusions, review pending patch deployments; includes rules for an unattended patching agent |
| [`arcane-disk-cleanup`](skills/arcane-disk-cleanup/SKILL.md) | Measure volumes/images before pruning anything |
| [`arcane-gitops`](skills/arcane-gitops/SKILL.md) | Inspect and trigger GitOps syncs, follow the activity to completion |
| [`arcane-health-check`](skills/arcane-health-check/SKILL.md) | One read-only pass: environments, failed activities/jobs (no noise), unhealthy containers, pending updates. Good as a scheduled morning check |
| [`arcane-templates`](skills/arcane-templates/SKILL.md) | Find and review a template, create a project from it, fill credentials in the UI, deploy; save a stack as a template |
| [`arcane-inline-edits`](skills/arcane-inline-edits/SKILL.md) | Change a standalone container, create one from a full spec, edit a project's include/config files, build an image from a Dockerfile in chat |
| [`arcane-project-migrate`](skills/arcane-project-migrate/SKILL.md) | Copy or move one or many projects with their volume data to another agent, changing paths or other values on the way (per-host global variables, common or per-project `.env` values, compose replacements), and check each `.env` arrived by name only (values never in chat); export/import go through the UI |
| [`arcane-env-copy`](skills/arcane-env-copy/SKILL.md) | Copy env values between projects and containers without seeing them; turn a standalone (Unraid) container into a project and switch over |
| [`arcane-approvals-and-env-fill`](skills/arcane-approvals-and-env-fill/SKILL.md) | How approval forms work; fill a new project's `CHANGE_ME` values (settings in a form, secrets on a one-time page or in the Arcane UI) |
| [`arcane-github-deploy`](skills/arcane-github-deploy/SKILL.md) | Deploy a GitHub repo as a regular Arcane project: CI builds to GHCR, Arcane pulls. Includes templates and GHCR `denied` troubleshooting |

The same files reach Claude several ways, so the server connection alone is enough:

- **As MCP skills (hosts that support `io.modelcontextprotocol/skills`):** the server lists every playbook
  with `skills/list` (name, description, and a manifest with each file's sha256 and size) and serves the
  files with `resources/read` at `skill://<name>/SKILL.md` (plus `skill://arcane-github-deploy/templates/...`).
  The host loads a skill only when a job needs it, and it updates with the server. The text is read once
  from the bundled files at startup; nothing from your homelab (container names, logs, templates) ever goes
  into a skill. Set `SKILLS_ENABLED=false` to turn this off.
- **Over MCP (any client, including claude.ai):** the server also serves them through `arcane_playbook` and
  as MCP prompts, for clients without the skills extension. The image bundles `skills/`, so there is
  nothing to install.
- **Claude plugin (Claude Code / desktop Code tab):** installs all of them as native skills at once. In a
  host that also loads the server's MCP skills you'll see each playbook twice; the plugin is then optional.
  ```
  /plugin marketplace add joshnewman17/arcane-cli-mcp
  /plugin install arcane@arcane-mcp
  ```
  The plugin ships skills only. Add the server itself with your own URL and credentials (see
  [Connect Claude](#4-connect-claude)), since a private homelab URL doesn't belong in a public repo.
- **Manually:** upload each folder as a zip under claude.ai **Settings → Capabilities → Skills**, or copy
  them to `~/.claude/skills/`.

All of them resolve `env_id` first, treat `needs_confirmation` as "stop and ask", and suggest
recording significant changes in your homelab notes.

## Audit log

Every tool call is one JSON line on stdout and in `/data/audit.log`:

```json
{"ts":"2026-10-22T03:52:32.589+00:00","tool":"arcane_run","argv":["projects","destroy","foo","--env","0","--json"],"env_id":"0","confirm":false,"outcome":"needs_confirmation","exit_code":null,"duration_ms":0}
```

`outcome` is one of `ok`, `error`, `blocked`, `rejected`, `needs_confirmation` or `self_target`. The log isn't rotated,
so rotate it with logrotate or the Unraid CA tooling if it grows.

## Development and testing

```bash
uv venv --python 3.12 && uv pip install -e ".[dev]"
```

```bash
.venv/bin/pytest -q
```

The unit tests cover every blocked, confirm and read-only rule, argument sanitisation, timeout
selection, JSON parsing and truncation, `needs_confirmation` detection, API path validation, and
redaction. They mock `subprocess.run` with canned output. `tests/test_server.py` runs a real MCP
client against the server in-process, with `tests/fake_arcane_cli.py` standing in for the binary.
It covers bearer auth, `/healthz`, and the stdio transport.

Integration tests are opt-in and read-only (`doctor`, `environments list`, `containers list`, `containers updates`):

```bash
ARCANE_IT=1 ARCANE_URL=http://192.168.1.10:3552 ARCANE_API_KEY=arc_... .venv/bin/pytest -m integration
```

### MCP Inspector

stdio:

```bash
npx @modelcontextprotocol/inspector -e ARCANE_URL=http://192.168.1.10:3552 -e ARCANE_API_KEY=arc_... -e AUDIT_LOG_PATH=./audit.log .venv/bin/arcane-cli-mcp --transport stdio
```

HTTP: start the container (or `.venv/bin/arcane-cli-mcp`), run `npx @modelcontextprotocol/inspector`,
choose **Streamable HTTP**, URL `http://localhost:8080/mcp`, and add the header
`Authorization: Bearer <MCP_AUTH_TOKEN>`.

## Image patching

Arcane v3.4 added **Scheduled Image Patching**: on a schedule (`0 3 * * *` by default) it patches images whose latest
scan found fixable OS-package CVEs with [Copacetic](https://project-copacetic.github.io/copacetic/), producing a
`<tag>-patched` image (the suffix is a setting), verifies it and then, depending on **After verification**:

| After verification (UI) | Settings | What happens |
| --- | --- | --- |
| Patch only | `imageAutoPatchDeploy=false` | The patched image is kept; nothing is deployed. |
| Require approval | `imageAutoPatchDeploy=true`, `imageAutoPatchApproval=true` | A deployment is proposed for each running workload and waits in Security > Deployments. |
| Deploy automatically | `imageAutoPatchDeploy=true`, `imageAutoPatchApproval=false` | Running workloads are recreated on the patched image. |

A Compose project's policy (`imageAutoPatchProjects`: `automatic`, `approval` or `disabled`) overrides that default
for its services; standalone containers follow the default. Auto Update exclusions, the update-disabled label and
digest-pinned images keep a workload out of deployments. `imageAutoPatchSources` (empty means every eligible image)
narrows what is patched.

**Prerequisites:** vulnerability scanning on, and Docker's **containerd image store** on the agent
(`"features": {"containerd-snapshotter": true}` in `daemon.json`, then a Docker restart). Without it every patch fails
with "image patching requires Docker's containerd image store".

**What this server does:** `arcane_check what="patching"` (text or JSON) and `arcane_patch_board` (the same as an
interactive card) read all of it (GET only) and group failures by cause:
`containerd_store`, `local_build`, `digest_pinned`, `unsupported_os`, `repo_lag`, `interrupted`, `timeout`,
`package_manager`, `other`. The codes are stable, so an agent can act on them without parsing messages. Targets
with a newer upstream image are marked to update instead (how many CVEs the update clears is unknown until the new
image is pulled and scanned). The
[`arcane-image-patching`](skills/arcane-image-patching/SKILL.md) playbook says what to recommend for each.
The board also lists, per deployment and for patchable targets, the exact patch tool calls to make next (`propose`,
`propose_patch`); like hand-offs they are only shown.

Three tools write, each with a dry-run preview first and `confirm=true` (or an approval form) to apply:

| Tool | Sends (and nothing else) | Notes |
| --- | --- | --- |
| `arcane_patch_image` | `POST /api/agents/{id}/images/{sha256}/patch` with `{"scanId": <id>}` | Up to 10 images; only scanned targets; `wait`, `on_failure` |
| `arcane_patch_deployment` | `POST /api/agents/{id}/updater/patches/{deploymentId}?action=approve\|reject\|rollback` | Only actions valid for the row's state; not for this server's own project |
| `arcane_patch_settings` | `PATCH /api/agents/{id}/settings` with patching keys only, and `PATCH /api/agents/{id}/jobs/schedules` with `imageAutoPatchInterval` for `schedule` | `env_id` required (Arcane's default is every agent) |

These and the two calls of `arcane_global_secret` (`POST /api/variables` with a new secret, `PATCH /api/variables/{id}`
with a secret's new value) are the server's only non-GET REST calls. `ArcaneWriter` ([`writer.py`](src/arcane_mcp/writer.py)) checks each
request against that allowlist (method, path, query and body keys) before sending it, refuses in read-only mode
(`ARCANE_MCP_READONLY` or a read-only bearer caller) and audits it with the caller. The settings tool uses the REST
`PATCH` rather than `arcane-cli settings set`, because one request writes both After verification flags at once
and `settings set` / `settings update` stay blocked in `policy.py` for every key. `jobs run` (for example
`jobs run auto-patch`, "patch now on the schedule's terms") needs confirm: with automatic deployment it recreates
workloads. What stays UI-only: Docker's containerd image store, vulnerability scanning settings, and everything
outside the patching keys. The API key needs `images:patch` (patch now), `image-updates:apply` (deployments) and
`environment-settings:update` (settings; `schedule` needs `jobs:update`) for these tools; without them Arcane answers 403 and refuses that request.
`environment-settings:update` is not limited to the patching keys on Arcane's side (this server's allowlist is what
limits it), so leave it off the key if you'd rather change patching settings only in the UI. The board reads with
`vulnerabilities:list`, `images:list`, `image-updates:read` and `environment-settings:read`.

arcane-cli has patching commands since v3.6 (`images patch`, `images patches`, `updater patches`). The board and the
patch tools keep using the REST API: they need the full patch records, pick a deployment by its ID, check that the action still
applies, protect this server's own containers and wait for the result. Through `arcane_run` the lists are
read-only, `images patch` asks first, and `updater patches approve|reject|rollback` points to `arcane_patch_deployment`.

## Arcane v2 and v3

Arcane v3 renamed the API surface: `/api/environments/...` became `/api/agents/...` (no fallback), `arcane-cli`'s
`environments` command became `agents`, and its global `--env` flag became `--agent`, which, left out, now means
*every* agent. A CLI of one major cannot drive a server of the other, so the image bundles the latest `arcane-cli`
of each (`arcane-cli-v2`, `arcane-cli-v3`) and the MCP server picks the one that matches your Arcane server:

- On first use (and again every 5 minutes, so an Arcane upgrade is noticed without a restart) it reads the public
  `GET /api/version`. A build whose version isn't semver (`next`, `dev`) is told apart by its routes instead
  (`/api/app/version` is v3, `/api/app-version` is v2).
- The matching binary runs, with `--env` or `--agent` as that CLI expects. `--agent` is always passed explicitly on
  environment-scoped commands, so a v3 command can never fan out to every host. Commands written for the other
  generation are translated (`environments list` runs as `agents list` on v3, and the reply says so).
- `arcane_api_get` and the other API reads accept `/api/environments/...` or `/api/agents/...` and use the spelling
  your server serves.
- If the server can't be reached, the newest installed CLI is assumed and the guess is retried after 30 seconds.
  `arcane_run`'s `doctor` output and the startup log say which CLI was chosen and why. Pin it with
  `ARCANE_CLI_GENERATION=2` or `3` if you need to.
- With only one `arcane-cli` installed (a local `pip install`), point `ARCANE_CLI_PATH` at it. If it doesn't match
  your server's major, tool calls fail with a message saying which CLI to install.

The command policy covers both command trees. The v3 additions are classified like their v2 equivalents:
`agents create`/`update` and `settings set` are blocked, `agents list/get/test/version` and `gitops history/preview`
are read-only, and `agents delete`, `agents tunnel restart` and `gitops resolve` ask first.

## Upgrading the pinned CLIs

The CLI is in early development and renames flags between releases (e.g. `--env` → `--env-var`,
`--disabled` → `--enabled=false`, `templates download --output` → `--output-file`; v3 removed the old names, and
renamed `--env` to `--agent`). The image pins one release per major (`ARCANE_CLI_V2_VERSION`, `ARCANE_CLI_V3_VERSION`).
To upgrade:

Renovate watches `getarcaneapp/arcane` releases and opens a PR per major (label `arcane-cli`, never auto-merged) that
bumps `ARCANE_CLI_V2_VERSION` or `ARCANE_CLI_V3_VERSION` in the `Dockerfile` and `docker-compose.yml` together. On that
PR the `arcane-cli-bump` workflow regenerates `tests/fixtures/cli-commands-v2.txt` and `-v3.txt` and comments with the
added and removed commands. Pushes made
with the default `GITHUB_TOKEN` don't trigger CI, so add a `BUMP_TOKEN` secret (a fine-grained PAT or app token with
`contents: write`) if you want the tests to re-run on that commit. The manual steps, for when you bump by hand:

1. Check the [release notes](https://github.com/getarcaneapp/arcane/releases).
2. Bump `ARCANE_CLI_V2_VERSION` or `ARCANE_CLI_V3_VERSION` in the `Dockerfile` and `docker-compose.yml`. Optionally set
   `ARCANE_CLI_V2_SHA256` / `ARCANE_CLI_V3_SHA256` to the tarball's checksum.
3. Regenerate that major's command tree:
   `scripts/dump_cli_commands.py /path/to/arcane-cli > tests/fixtures/cli-commands-v<major>.txt`.
   `test_known_commands_match_pinned_clis` fails until `KNOWN_COMMANDS` in `policy.py` matches the union of both
   trees exactly (a command another major still has stays in).
   Review every new path: look for destructive verbs, credential- or settings-related commands (block them),
   and anything that reads a local file, whether as a flag or a positional argument (block it).
4. Update `policy.py` and the tests, run `pytest`, then push. CI publishes the image, and Arcane picks it up.
5. Look for image patching commands (`images patch`, `updater patches`, settings for `imageAutoPatch*`). The patch board and the patch tools use the REST API only because the CLI has none; when the CLI gains them, prefer them.

Also check the scan in Arcane afterwards (`images vulnerabilities image ghcr.io/joshnewman17/arcane-cli-mcp:latest`).
CLI releases are the usual fix for Go standard-library CVEs, since each release is built with a newer Go.
Debian package CVEs (zlib, openssl, ...) clear on the next clean rebuild, weekly or via **Run workflow**, once
Debian has published the fix.

The image downloads the release tarball (`arcane-cli_linux_<arch>.tar.gz`) directly rather than
piping `install-cli.sh` to `sh`. Current releases ship tarballs, while the install script
downloads a bare binary name.

## Known gaps

- Podman commands that take a local file (`kube play|down`, `quadlets install`) and podman secret
  create/update are blocked. Use the Arcane UI for those.
- `plugin *` is blocked: plugins are third-party code that runs inside Arcane and on every agent. `arcane_api_get` also refuses plugins' own
  pages and routes (`/api/plugins/<id>/...`).
- Saved Git credentials (`repos credentials create|update`) and external secret providers
  (`secrets providers create|update|test`, Arcane v3.4) are blocked too: they carry credentials. Listing both works.
- Global secrets can't be set with `arcane_run`: their values would pass through the chat. That covers `secrets
  create|update`, `variables create|update --secret`, updating a variable that is already a secret, and giving a
  value to a credential-named variable (`DB_PASSWORD`, `API_KEY`, ...). Use `arcane_global_secret`, where the user types the
  value on a one-time page, or the Arcane UI. `secrets list` shows
  names only (`variables list` leaves secrets out since CLI v3.4), and `secrets delete` works with your confirmation.
- A container's environment shows the values it was started with. Credential-named ones are hidden, so give secrets
  names that say so.
- Project archives (`projects export|import`, Arcane v3.2) are blocked: they read or write a tar.gz on the MCP
  container's own disk. Export and import projects in the Arcane UI; to move a project to another agent, use
  `projects copy|move` (with `--volumes` for its data), see [`arcane-project-migrate`](skills/arcane-project-migrate/SKILL.md).
- Swarm: `arcane_run` can list and, with your confirmation, change services, stacks and nodes (Arcane v3.6). Deploying
  a stack needs a local compose file and a service's command needs `--`, so both are done in the Arcane UI.
- `--` isn't accepted in `args`: the CLI would read the flags this server adds after it as plain arguments.
- Webhook creation, and REST writes other than the image patching and global secret calls are out of scope.
- Re-check `/healthz` and a `containers list` after any CLI bump. The JSON shapes can change.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability privately and how to deploy the server safely.

## License

[MIT](LICENSE)
