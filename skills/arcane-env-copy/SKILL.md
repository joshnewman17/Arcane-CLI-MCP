---
name: arcane-env-copy
description: Copy environment values (passwords, API keys, any setting) between Arcane projects and standalone containers without the values passing through chat, or turn a standalone container (for example one Unraid's Docker tab manages) into an Arcane compose project and switch over to it. Use when the user wants a secret from one app in another, wants to move a container's settings into a project, or wants Arcane to manage an Unraid container.
---

# Copy env values, and move a container into a project

Tools: `arcane_env_copy`, `arcane_container_convert`, `arcane_container_cutover`, `arcane_status_board`,
`arcane_project_compose`, `arcane_project_view`, `arcane_environments`, `arcane_run`.

## Ground rules
- **You never see the values.** These tools read and write them on the server. Results show variable names,
  what happens to each (added, overwritten, unchanged, skipped with a reason, missing) and whether a value is
  `set` or `empty`. Don't ask the user for a value and don't try to read one another way (logs, `containers
  get`, `arcane_api_get`). If a result says `withheld`, a value would have shown: tell the user to check the
  target in the Arcane UI.
- Every change previews first. `needs_confirmation: true` means stop, show the user the plan, and ask. Call
  again with the same arguments plus `confirm=true` only after their yes. Never auto-retry with `confirm=true`.
- This MCP server's own project and containers are refused as source and target (their environment holds this
  server's credentials).
- Resolve `env_id` with `arcane_environments` first when more than one environment exists.

## Copy env values
1. **Find both ends.** `arcane_status_board {"container": "<name>"}` tells you whether a container is standalone
   or part of a project. A project's container is copied into through its project
   (`{"project": "<name>"}`), never directly: a redeploy would undo it.
2. **Preview.** `arcane_env_copy {"source": {...}, "target": {...}, "keys": ["DB_PASSWORD"]}`, or
   `"all_keys": true` (leaves out PATH/HOME/HOSTNAME and values that only repeat the image's defaults), with
   `"exclude"` for names to leave out. Existing target variables are skipped unless `"overwrite"` is `true` or
   lists them; overwrite only what the user named.
3. **Show the plan** in names only: what's added, what's overwritten, what's skipped and why. Say what applying
   it does:
   - into a **project**: only its `.env` changes. Running containers keep the old values until the project is
     redeployed. If the result lists `unreferenced`, the compose file doesn't use those names yet: offer to
     add `KEY: ${KEY}` under the service's `environment` with `arcane_project_compose` (a separate diff to
     approve).
   - into a **container**: it is **recreated** with the new environment (restart, new ID; data not in a volume
     is lost).
4. After their yes, call again with `confirm=true`. `verified: true` means the target was read back and
   matches; `not_verified` lists names that didn't.
5. For a project, ask before redeploying: `arcane_run ["projects", "redeploy", "<project>"]`.

## Turn a standalone container into a project
Typical case: an Unraid-managed container (`unraid_managed: true` in the results) that the user wants Arcane
to own. Three steps, each confirmed on its own: **convert** (creates the project, deploys nothing), **review
and adjust**, **cutover**.

1. **Convert, preview.** `arcane_container_convert {"container": "<name>", "project": "<new-name>"}`. Show
   the user the compose file, the env variable names, and every line of `notes`. Things Arcane can't see and
   so can't carry:
   - **Unraid "Extra Parameters"** (`--device`, `--runtime=nvidia`, `--shm-size`, `--ulimit`, `--sysctl`,
     `--add-host`, `--dns`, `--log-opt`, `--security-opt`). Ask the user to open the container in Unraid's
     Docker tab, check the Extra Parameters field and the device and GPU settings, and tell you what's there.
   - The **MAC address**: on a macvlan network the new container keeps the static IP but gets a new MAC, so a
     DHCP reservation or firewall rule tied to the MAC needs updating.
   - An overridden **entrypoint** or **healthcheck** (left to the image's defaults).
   `blocked: true` with `risks` (privileged mode, the Docker socket, system paths) can't be approved through
   MCP; the user creates that project in the Arcane web UI.
2. **Create.** After their yes, the same call with `confirm=true`. The project now exists with the values in
   its `.env`, **not deployed**; the old container keeps running.
3. **Adjust.** Add what step 1 found (devices, GPU, shm size, ...) with `arcane_project_compose`, one diff at
   a time. Keep the volumes and binds as they are: they point at the same appdata, which is how the data
   carries over. There is no `container_name` (so the two can exist side by side); add one afterwards if the
   user wants the old name.
4. **Before the cutover**, have the user, in Unraid's Docker tab:
   - turn the old container's **autostart off**, or Unraid starts it again at the next array or Docker start
     and it fights the project for its ports or IP;
   - not press **Update** or **Apply** on it, and exclude it from any auto-update plugin (CA Auto Update):
     either recreates and starts it.
5. **Cutover, preview.** `arcane_container_cutover {"container": "<name>", "project": "<project>"}`. Show the
   steps and `warnings`. It stops the old container (never removes it), brings the project up, and if the
   project isn't fully running it takes it down again and restarts the old container (`rolled_back: true`).
   Brief downtime; with a static IP the project can't start until the old container is stopped.
6. After their yes, `confirm=true`. Then check it with `arcane_project_view {"project": "<project>"}` and have
   the user open the app.
7. **Going back:** `arcane_container_cutover {..., "rollback": true}` (project down, old container started),
   confirmed the same way.
8. **Clean up later.** Once the project has run well for a while, the user removes the old container in
   Unraid (its appdata folders stay, the project uses them). Until then it's the fallback.
