---
name: arcane-approvals-and-env-fill
description: How approval forms work for Arcane changes, and how to fill a new project's CHANGE_ME values (ports, time zone, tags in a form; passwords and keys on a one-time page or in the Arcane UI) without them passing through chat. Use after creating a project from a template or compose file, whenever a project's .env still has CHANGE_ME, or when a result says approval="form", declined=true or approval="unavailable".
---

# Approval forms, and filling a project's .env

Tools: `arcane_env_fill`, `arcane_global_secret`, `arcane_project_compose`, `arcane_template_deploy`, `arcane_project_create`,
`arcane_run`.

## Approval forms
Some clients show MCP forms (elicitation). There, the user approves a change in a form the client shows, not
by saying yes in chat. Approval forms are off by default for now (`APPROVAL_FORMS=off`), so usually you get
`needs_confirmation` and ask in chat. The `.env` forms and the secrets page below are a separate setting
(`ENV_FILL_FORMS`, on by default) and keep working.

- Preview as always: call without `confirm`. A result with `approval: "form"` means this client shows forms.
- When the user wants the change, call again with the same arguments and `confirm=true`. The form opens; the
  change runs only if they approve it there. `confirm=true` alone never runs it on such a client, so don't
  ask "shall I?" in chat first and then again in the form: one question is enough, and the form is it.
- Deletes and destroys (`projects destroy`, `images remove`, `templates delete`, a cutover) ask the user to
  type the target's name. A wrong name counts as a no.
- `declined: true`: they said no (or typed the wrong name, or closed the form). Nothing changed. Don't retry
  or ask again unless they bring it up.
- `approval: "unavailable"`: the server requires forms (`APPROVAL_FORMS=required`, or `ENV_FILL_FORMS=required`
  for `arcane_env_fill`) and this client has none.
  Point the user to the Arcane web UI for that change.
- Blocked commands, read-only mode and `self_target` are decided before any form; a form never unblocks them.
- Clients without forms keep the usual flow: `needs_confirmation: true` -> ask in chat -> `confirm=true`.

## Fill a project's .env
After `arcane_template_deploy`, `arcane_project_create` or `arcane_container_convert`, the result names the
variables left as `CHANGE_ME` and which `arcane_env_fill` kind fits each.

1. **Settings first** (ports, `TZ`, `PUID`/`PGID`, domains, host paths, image tags): `arcane_env_fill
   {"project": "<name>", "values": {"TZ": "Europe/Berlin"}}`. Put sensible suggestions in `values`; on a client
   with forms they appear prefilled and the user changes or confirms them. Without forms, ask the user for the
   ones you don't know, pass every value in `values`, show the preview and call again with `confirm=true` after
   their yes. Names that look like credentials are refused here.
2. **Then secrets**: `arcane_env_fill {"project": "<name>", "kind": "secrets"}`. Never ask for a password, token
   or key in chat, never pass one as an argument, and never make one up.
   - `pending: true`: the user got a one-time link to a page on this server. Tell them it works once and expires
     in about 10 minutes. When they say they've saved it, call the same thing again: it reports what is still
     unfilled (or opens a new link for what's left).
   - `fill_in_ui`: this client can't open the page (or the server has no public URL). Give the user that link
     to the project in the Arcane UI and ask them to replace `CHANGE_ME` in its `.env` there.
   - `declined: true`: they didn't open the page. Offer the Arcane UI instead; don't ask for the values.
3. **Check** with `arcane_project_compose {"project": "<name>"}`: `env_unfilled` must be `[]`.
4. **Deploy** only with the user's OK: `arcane_run ["projects", "up", "<name>"]` (or `redeploy` for a running
   project; running containers only see new `.env` values after that).

## Global secrets
A value several projects share (`${NAME}` in their compose files) can be an Arcane global secret:
`arcane_global_secret {"name": "PLEX_TOKEN"}`. The user types the value on the same kind of one-time page, which
says whether saving creates the secret or replaces it. `arcane_run` refuses to set secrets.

- `pending: true`: tell them the page works once and expires in about 10 minutes. When they say they've saved it,
  call `arcane_global_secret {"check": "<check_id>"}`: `saved: true` means it's in Arcane.
- `set_in_ui`: the page isn't available here, or saving failed (`error` says why). Give them that link.
- `declined: true`: they didn't open the page. Don't ask for the value.
- Projects get the value at their next deployment: redeploy only with the user's OK.

Results show variable names only. If one says `not_verified`, ask the user to check the `.env` in the Arcane UI.
This server's own project, and read-only mode, are refused.
