---
name: arcane-templates
description: Find an Arcane template (community registry or the user's own), review it, and create a project from it; or save a compose file or an existing project as a reusable template. Use when the user wants to install an app "from a template", asks what templates exist, or wants to turn a stack into a template.
---

# Templates with Arcane

Tools: `arcane_template_read`, `arcane_template_deploy`, `arcane_template_save`, `arcane_project_compose`,
`arcane_environments`, `arcane_run`.

## Ground rules
- Templates are global: one template serves every environment. Projects are per environment, so resolve
  `env_id` with `arcane_environments` before creating one when more than one environment exists.
- Registry templates (any `source` other than `custom`) are third-party compose files. Show the user what they
  run before anything is created.
- `needs_confirmation: true` means stop and ask. Never auto-retry with `confirm=true`.
- Credentials never pass through chat: they are `CHANGE_ME` in the generated `.env` and the user fills them in
  the Arcane UI.

## Create a project from a template
1. **Find it.** `arcane_template_read {"search": "<app or tag>"}`. If several match, ask which one.
2. **Review it.** `arcane_template_read {"template": "<id or exact name>"}`. Tell the user the images (and their
   tags: a moving tag like `latest` means updates arrive on redeploy), the published ports, the host paths it
   mounts and the env defaults. If it has `risks`, stop: such stacks are created in the Arcane UI.
3. **Check for clashes.** `["projects", "list", "--all"]` for the project name, and
   `["containers", "list", "--all"]` for ports already published on that environment. Suggest `env_values`
   for any port or path that clashes, plus TZ/PUID/PGID if the template uses them.
4. **Preview.** `arcane_template_deploy {"template": ..., "project": ..., "env_id": ..., "env_values": {...}}`.
   Show the user the images, services and generated `.env`, and ask them to approve.
5. **Create** with the same arguments plus `"confirm": true`, only after their yes. Nothing is deployed yet.
6. **Credentials.** If `placeholders` is not empty, ask the user to open Arcane -> Projects -> <project> -> .env and
   replace each `CHANGE_ME`. Check with `arcane_project_compose {"project": ...}` until `env_unfilled` is `[]`.
7. **Deploy** with the user's OK: `["projects", "up", "<project>"]`. Then check it with `arcane_check {"what": "project", "project": "<project>"}`
   (or `["containers", "list", "--all"]`) and the latest activities.

## Save a template
- **From compose content:** `arcane_template_save {"name": ..., "compose": ..., "description": ..., "env_values": {...}}`.
  Reference settings as `${VAR}` so the template stays reusable; host-specific paths and ports belong in
  `env_values`, not hard-coded.
- **From an existing project:** read it with `arcane_project_compose {"project": ...}` first. Values shown as
  `[REDACTED]` can't be saved: replace each with a `${VAR}` reference.
- **Change one of the user's templates:** `arcane_template_save {"template": "<id or name>", "compose": ...}` returns a
  diff. Registry templates can't be edited; save a copy under a new name instead.
- Every save previews first (`needs_confirmation`); call again with `confirm=true` only after the user approves.
- **Delete** a custom template: `["templates", "delete", "<id>"]` (asks first). Projects made from it keep their own copy.

## Registries
- List them: `["templates", "registries"]`. Enable, disable or rename one: `["templates", "registries", "update", "<id>", "--enabled=false"]`
  (asks first). Adding a new registry is done in the Arcane UI.

## Finish
- Summarise what was created, which values the user still has to fill in, and how to reach the app (host and port).
