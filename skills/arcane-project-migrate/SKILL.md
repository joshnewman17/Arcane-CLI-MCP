---
name: arcane-project-migrate
description: Copy or move one or many Arcane compose projects, with their volume data, to another agent (Docker host), change host-specific values (appdata paths, ports) on the way, and check each .env arrived intact without any value passing through chat. Use when the user wants to move apps to another server, duplicate stacks on a second host, retire a host, change a path across many projects during a move, or asks about exporting or importing a project.
---

# Copy or move a project to another agent

Tools: `arcane_project_migrate`, `arcane_environments`, `arcane_status_board`, `arcane_project_view`, `arcane_run`,
`arcane_env_copy`,
`arcane_project_compose`, `arcane_project_file`, `arcane_env_fill`, `arcane_cli_help` (arcane-cli-mcp server).

## Ground rules
- **Secrets stay out of chat.** Arcane sends the project folder (compose files and `.env`) straight from one
  agent to the other; this server only sees the preflight checks and an activity id. Keep it that way:
  - Never read a `.env` (the server blocks it), and don't check values with `containers get`, logs or
    `arcane_api_get`. Redaction there goes by variable name and can miss a secret with an unusual name.
  - Check the `.env` with `arcane_env_copy` previews (step 5), which compare values on the server and show
    names only.
  - Don't ask the user for a password or key. One that has to change on the new host goes through
    `arcane_env_fill` with `kind: "secrets"` (a one-time page) or the Arcane UI.
- **Export and import are not available here.** `projects export|import` read or write a tar.gz on this
  server's own disk and are blocked. If the user wants an archive file, they export or import it in the
  Arcane UI. A direct copy to another agent needs no file.
- `projects copy` and `projects move` always need `confirm=true`. Show the plan, wait for an explicit yes, and
  never retry with `confirm=true` on your own.
- Never migrate the MCP server's own project (`arcane-cli-mcp`) or its tunnel: those calls return
  `self_target: true`. Tell the user to do it from the Arcane UI. Never set `allow_self=true` yourself.
- The source agent runs the transfer, so `env_id` is the source; `--to` takes the target agent's id. An agent too
  old for transfers shows up as a `source_unsupported` / `target_unsupported` preflight check.

## Several projects, or values that change on the way: `arcane_project_migrate`
Prefer it over the manual steps below whenever more than one project moves, or anything has to change on the new
host. It does steps 4 to 7 for each project on the server, one at a time, and stops at the first failure.

1. **Decide how the new value is supplied.** Ask the user, and look at one project with `arcane_project_compose`:
   - **Per-host global variable** (best for a shared path like appdata): compose files use `${APPDATA}`, and each
     agent has its own `APPDATA`. Pass `global_vars: {"APPDATA": "/mnt/tank/appdata"}` (created for the target
     agent only). A project's `.env` wins over a global, so add `env_unset: ["APPDATA"]` where a `.env` sets it.
     Hard-coded paths become references with `compose_replace: {"/mnt/user/appdata": "${APPDATA}"}`.
   - **Same value in every project's `.env`**: `env_set: {"APPDATA": "/mnt/tank/appdata"}`.
   - **A different value per project**: list it as `{"project": "plex", "env_set": {"MEDIA": "/mnt/tank/media"}}`;
     per-project values win over the common ones.
   - A value can reference another variable: `"${APPDATA}/sonarr"` stays live.
   - Passwords and keys never go in these arguments (refused): after the move, `arcane_env_fill` with
     `kind: "secrets"` on the target.
2. **Preview.** `arcane_project_migrate {"projects": [...], "to": "<target>", "env_id": "<source>", ...}` without
   `confirm`. Show the user, per project: the `.env` changes (names, the new values they gave, added/changed/
   removed), the compose diff (changed lines only), `warnings` (for example variables nothing sets on the
   target), `refused` items and why, the global variables, and the downtime (each source stops while its volume
   data copies and, for a move, until its target is up). Order leaf services first, databases and the services
   others depend on last.
3. **Run** the same call with `confirm=true` after the user's yes. It can take a while (volume data); where the
   client supports tasks it runs in the background.
4. **Report** each result: `status` (`done`, or where it stopped: `transfer refused` with its `checks`,
   `transfer failed`, `env mismatch`, `edit failed`, `unhealthy after start`), `env_check`, `edits`, `health`,
   and `not_run`. A moved source is stopped with its files and volumes kept; its result says how to start it
   again. Don't retry a failed project on your own: show the failure and ask.
5. Bind-mount data (appdata folders) still has to reach the new path on the target: the tool changes where the
   project looks, not what is there. Say so, and finish as in **Finish** below.

The rest of this skill is the manual way, for one project at a time or when the user wants to see each step.

## Copy or move?
- **copy** deploys a second instance on the target; the source keeps running as before. It's good for a trial
  run. Watch out for two instances of the same app writing to the same external resources (a shared
  database, an MQTT topic, a bot token that allows only one connection).
- **move** copies, then stops the source once the target succeeded (Arcane v3.2 keeps the source's files and
  volumes, so it can be started again; its webhooks are re-pointed to the target when the API key may
  manage webhooks, and the summary says how many). Volume data is included by default.
- A **GitOps**-managed project can't be moved until its sync is unlinked (the sync would redeploy the source).
  A copy works, but the copy isn't managed by the sync.

## Steps
1. **Pick both agents.** `arcane_environments`; confirm the source and the target with the user by name.
2. **Look at the project on the source.** `arcane_project_view {"project": "<name>", "env_id": "<source>"}`:
   state, containers, and the volumes and bind mounts its services use. Tell the user what will and won't
   come along:
   - **Named volumes** in the project are copied with `--volumes` (the source is **stopped** while their data
     is copied, then started again).
   - **Bind mounts** (host paths such as `/mnt/user/appdata/app`) and **external** volumes and networks are
     not copied. Their data has to reach the same path on the target some other way (rsync, a NAS share).
     External volumes and networks must already exist on the target, or the preflight blocks the move.
   - Images the project **builds** are rebuilt on the target.
   - Host-specific settings in `.env` (ports, host paths, `PUID`/`PGID`, domains) or in the compose file may
     need new values on the target. Ask what has to change **before** the transfer: those edits are made on
     the target while it is still stopped (step 6).
3. **Show the plan and ask**: copy or move, target agent, new name (default: same name), `--volumes` or not,
   what changes on the target, and the downtime while volume data is copied. If anything changes on the
   target, plan `--start=false`; otherwise it starts when the source is running now. For a database or a large
   volume, suggest a quiet time. With **move** and `--start=false` the app is down from the end of the copy
   until step 7, so have the edits agreed before you start.
4. **Run it.** `arcane_run {"args": ["projects", "copy", "<name>", "--to", "<target agent id>", "--volumes",
   "--start=false"], "env_id": "<source>"}` (or `"move"`; add `"--name", "<new name>"`; leave out
   `--start=false` when nothing changes). The first call returns `needs_confirmation`. Call again with
   `confirm=true` after the user's yes.
   - If the preflight blocks it, the result lists the checks (`code`, `message`). Report them, for example
     `name_conflict`, `volume_exists`, `external_network_missing`, `gitops_move`. Don't work around them.
   - Otherwise you get an `activityId`. Follow it with `["activities", "get", "<id>"]` on the source until it
     is done. The summary says how many volumes were copied and whether the target is running.
5. **Check the .env arrived, without reading it** (before any edit, so your own changes don't show as
   differences). Preview a copy from the source project to the target project, and never confirm it:
   `arcane_env_copy {"source": {"project": "<name>"}, "target": {"project": "<new name>"}, "all_keys": true,
   "env_id": "<source>", "target_env_id": "<target>"}`.
   - Every name in `unchanged` arrived with the same value.
   - `added` means the target lacks it, and `skipped` with "the target already has it" means the value
     differs. Report these names to the user.
   - `withheld` means a value would have shown: stop and tell the user to compare in the Arcane UI.
6. **Make the agreed changes on the stopped target** (`env_id` is the target in every call). Each one previews
   first and needs the user's yes; none of them starts the project.
   - **`.env` settings** (ports, paths, `PUID`/`PGID`, domains, tags): `arcane_env_fill {"project": "<new
     name>", "env_id": "<target>", "values": {"APP_PORT": "8081"}}`. A name that already has a value is
     replaced; the preview lists it under `present`.
   - **`.env` secrets** (a new password or key for this host): `arcane_env_fill {"project": "<new name>",
     "env_id": "<target>", "kind": "secrets", "keys": ["DB_PASSWORD"]}`. The user types it on the one-time page
     (or in the Arcane UI); never ask for it in chat. To reuse a value another project on the target already
     has, use `arcane_env_copy` with that project as the source.
   - **Compose file**: read it with `arcane_project_compose {"project": "<new name>", "env_id": "<target>"}`,
     then send the complete edited file; show the user the diff and confirm only after their yes. Values that
     look like secrets read back as `[REDACTED]`, and a file containing `[REDACTED]` is refused. If an inline
     secret is in the way, move it to the `.env` (`KEY: ${KEY}` in compose, the value via `kind: "secrets"`).
     Host-level settings (privileged, the Docker socket, system paths) are refused here: Arcane UI.
   - **Other files in the project folder** (a config file the compose mounts): `arcane_project_file`.
   Then `arcane_project_compose {"project": "<new name>", "env_id": "<target>"}` must show
   `env_unfilled: []`.
7. **Start it and verify.** `["projects", "up", "<new name>"]` with `env_id` set to the target (if it is
   already running because nothing needed to change, but you changed something anyway, use `redeploy`).
   Then `arcane_status_board {"project": "<new name>", "env_id": "<target>"}`: running, and healthy where
   there is a healthcheck. If not, use `arcane_project_view` for the failing container's logs.

## Finish
- Summarise: what moved where, volumes copied, `.env` check result (names only), the target's state.
- After a **move**, the stopped source still holds its files and volumes. Offer to remove it only once the
  user is happy with the target, as a separate step: `["projects", "destroy", "<name>"]` on the source (asks
  first; add `--remove-volumes` only with explicit approval naming the volumes).
- After a **copy**, remind the user that both instances are running if they meant it as a trial.
- Mention anything left: bind-mount data still to sync, DNS or reverse-proxy entries pointing at the old host.
