---
name: arcane-inline-edits
description: Change a standalone container's settings, create a container from a full spec, edit the other files in a project's folder (include files, mounted config), or build an image from a Dockerfile written in chat. Use when the user wants to fix a setting on a container that isn't in a compose project, needs container options the create flags don't cover, has a stack split across include files, or wants a quick custom image without a repository.
---

# Containers, project files and inline builds

Tools: `arcane_container_edit`, `arcane_container_create`, `arcane_project_file`, `arcane_image_build`,
`arcane_project_compose`, `arcane_project_create`, `arcane_check`, `arcane_environments`, `arcane_run`.

## Ground rules
- Every change previews first. `needs_confirmation: true` means stop, show the user the diff or spec, and ask.
  Call again with `confirm=true` only after their yes. Never auto-retry with `confirm=true`.
- `blocked: true` with `risks` means the change gives a container control of the Docker host (privileged
  mode, dangerous capabilities, mounts of the Docker socket or system paths). It can't be approved through
  MCP: tell the user it is done in the Arcane web UI, or remove the setting.
- Credentials never pass through chat. Use `CHANGE_ME` and have the user fill the real value in the Arcane UI.
  Values shown as `[REDACTED]` can't be written back.
- Resolve `env_id` with `arcane_environments` first when more than one environment exists.
- Prefer compose projects for anything long-lived. Arcane's container API has no `devices`, `shm_size`,
  `tmpfs` size or `ulimits`, so a container that needs them belongs in a project (`arcane_project_create`).

## Change a standalone container
1. **Find it.** `arcane_check {"what": "status", "container": "<name>"}`. If it belongs to a project, change the
   project's compose file with `arcane_project_compose` instead (an edit here would be undone by the next
   redeploy); `arcane_container_edit` refuses those.
2. **Read its settings.** `arcane_container_edit {"container": "<name>"}`.
3. **Preview** with only the fields to change: `changes` (same shape as the read; `labels`, `binds` and
   `capAdd` replace the whole list) and `env_set` / `env_unset` for environment variables.
4. Tell the user that applying it **recreates** the container: it restarts, gets a new ID, and anything stored
   inside the container rather than in a volume is lost. Then apply with `confirm=true` after their yes.
5. **Check** with `arcane_check {"what": "status", "container": "<name>"}` that it is running (and healthy, if it has a
   healthcheck).

## Create a container from a full spec
1. Ask whether it should be a compose project instead. Use `arcane_container_create` for one-off containers
   or settings the `containers create` flags don't cover (healthcheck, `capDrop`, `readonlyRootfs`, tmpfs and
   volume mounts, static IPs, limits, labels).
2. **Check for clashes:** `["containers", "list", "--all"]` for the name and the host ports.
3. **Preview** `arcane_container_create {"spec": {...}}`. Show the user the image, ports, mounts and limits.
4. **Create** with `confirm=true` after their yes. Arcane pulls the image and starts the container right away.
5. If `placeholders` is not empty, ask the user to set those values in the Arcane UI (container -> Edit).

## Edit a project's other files
1. **List them.** `arcane_project_file {"project": "<name>"}`. Read one with `"file": "<name>"`.
2. **Write the complete new file** with `content`. Files live at the top of the project's folder (a plain
   name, no `/`). The main compose file goes through `arcane_project_compose`, and `.env` stays in the UI.
   A YAML file with `services:` is checked for host-level settings like a compose file.
3. Show the user the diff, then apply with `confirm=true` after their yes.
4. Nothing is redeployed. Ask before `["projects", "redeploy", "<project>"]`, then check it with
   `arcane_check {"what": "project", "project": "<project>"}`.

## Build an image from a Dockerfile in chat
1. **Pick the context.** A Dockerfile that needs no files (or only files already in a project's folder,
   copied by name): pass `project`. One that builds an app from a repository: pass `context` with the git URL
   (if the repo already has a Dockerfile, `["images", "build", "<git-url>", "-t", "<tag>"]` is enough).
2. **Preview** `arcane_image_build {"dockerfile": "...", "tags": ["name:tag"], "project": "<name>"}`. Show the
   user the base images and the Dockerfile. Pin base image tags rather than `latest`.
3. **Build** with `confirm=true` after their yes. The image is loaded into that host's Docker, not pushed.
4. **Use it** in a compose file (`image: name:tag`) or with `arcane_container_create`. Builds take a while;
   if one times out, check `["activities", "list"]`.

## Finish
- Summarise what changed, anything the user still has to fill in the Arcane UI, and whether a redeploy or
  restart is still needed.
