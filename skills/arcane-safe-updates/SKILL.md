---
name: arcane-safe-updates
description: Check Docker containers managed by Arcane for newer images and update them one at a time with verification. Use when the user asks to update containers, check for image updates, or "what needs updating" on their homelab.
---

# Safe container updates with Arcane

Tools: `arcane_environments`, `arcane_check`, `arcane_updates_board`, `arcane_update_sequence`, `arcane_run`, `arcane_cli_help`
(arcane-cli-mcp server).

## Ground rules
- If more than one environment might exist, call `arcane_environments` first, confirm which one with the user, and pass `env_id` on every call.
- Update one item at a time, in an order the user agreed to, and stop at the first failure.
- **Approval.** Ask before updating. A blanket answer ("do all the updates", "yes to all") is fine for routine
  items, as long as you first echo back the exact list and order you will run. Databases and core infrastructure
  (reverse proxy, DNS, auth, tunnels) always get their own explicit warning, even inside a blanket approval; for a
  database, offer the backup first (step 2).
- A result with `needs_confirmation: true` means stop and ask the user. Never retry with `confirm=true` on your own.
- If a flag is unclear, check `arcane_cli_help` instead of guessing.
- **Never update the MCP server's own deployment** (project `arcane-cli-mcp` and its tunnel container): it would drop
  this conversation's connection mid-call. Those calls return `self_target: true`. List it as "update from the Arcane
  UI" and move on. Never set `allow_self=true` yourself.
- **Don't assume anything updates itself.** A container's `autoUpdate: true` only means it's *eligible*. Whether Arcane
  actually auto-updates depends on the **Auto Update** job: check `["jobs", "list"]`. If that job is disabled or has
  `unmetPrerequisites`, nothing is updated automatically; say so.
- **Patched images.** A container on a `<tag>-patched` image (Arcane's Scheduled Image Patching, see the
  arcane-image-patching playbook) was patched in place from `<tag>`. Before updating it, check its patch record with
  `arcane_check {"what": "patching", "image": "<image>"}`: updating to a newer upstream tag replaces the patched image, and the next
  patch run patches the new one if it still has fixable OS CVEs. A pending patch deployment for the same workload
  goes stale once the container changes, so say so. Auto Update exclusions (excluded containers and the
  update-disabled label) and digest-pinned images also keep a workload out of patch deployments.

## Steps
Start with `arcane_check {"what": "updates"}` (read-only): every pending update with its current -> latest version, a
risk level, blockers and the command for each. It covers steps 1 and 2. If the user wants to go through the list
themselves ("show me my updates", "let me pick"), open `arcane_updates_board` instead (same data, as a sortable card).
Check results after an update in text, not with another board. Note the time you start (for step 4).

1. **Find updates.** `arcane_run {"args": ["containers", "updates", "--all"]}`
   (or `{"args": ["containers", "list", "--all"], "filter_has_update": true}`).
   For background, check `["jobs", "list"]` (is the Auto Update job enabled?), `["updater", "status"]` and
   `["updater", "history", "-n", "10"]`.
   Containers with `image_untagged: true` run an image Arcane only knows by its sha256 id, so they have no update
   status at all. Mention them separately rather than reporting them as up to date.
2. **Summarise** in a short table: item, current -> latest version (or image/tag), project (if any), and the
   risk level and notes from the check:
   - `level` comes from the update type: `same tag, new build` (a digest update, e.g. a `postgres:18` rebuild) is
     low; a new tag is medium; a major version bump or a database tag change is high.
   - **Unverified** (`stale`) items were last checked longer ago than UPDATE_STALE_MINUTES. Run their re-check
     command (`images updates check`, routine) before updating, so a stale flag doesn't trigger a backup and update
     for nothing. An update that finds the digest unchanged, or a project upgrade that finds no newer image to apply, reports "already up to date".
   - **Blocked** items have no update command: a Postgres major-version change (needs a dump/restore or
     `pg_upgrade`, never a plain update) or a container-name conflict (another container already uses a name the
     project's compose file sets; the upgrade fails until one is renamed or removed). Report them; don't work around.
   - **Stopped** projects start when upgraded. Ask whether the user wants that, or skip them.
   - `lastFailure` is the last failed automatic update. Repeated failures usually mean a blocker, not bad luck.
   - Items with `sameImage` share an image: one pull serves them all; update them together.
   - Databases come with a `backup` command. arcane-cli can't run commands inside a container, so the user runs it
     on the Docker host. Ask them to do that (and confirm it worked) before approving a database update.
     For a high-risk item, a restorable copy of its data helps too: `["volumes", "backups", "create", "<volume>"]`
     (asks first; a running database's volume copy may not be consistent, so the dump stays the primary backup),
     or a project export with its volumes in the Arcane UI (Arcane v3.2+; `projects export` is blocked here).
   Background on the risk notes:
   - **Moving tags**: `:latest`, `:nightly`, `:dev`, `:edge`, `main-*`/`develop-*`. The update can be any amount of
     upstream change (e.g. a `mealie:nightly` update is an unreviewed snapshot). Prefer pinning a release tag.
   - **Databases** (postgres, mysql/mariadb, mongo, redis with persistence). For **postgres**, only digest or minor
     updates within the same major version (`postgres:14` → newer `14.x`) are routine. A major bump (14 → 15+) needs
     a dump/restore or `pg_upgrade` and will not start on the old data directory: never propose it as a plain
     update, warn explicitly, and suggest a backup and a separate migration plan.
   - Core infrastructure: reverse proxy, DNS, auth/SSO, tunnels, anything other services depend on.
3. **Ask** which containers to update, and in what order. Suggest leaf services first and core infrastructure (proxy, DNS, databases) last.
4. **Update.** Prefer `arcane_update_sequence {"items": [...]}` with the approved list in order: it updates one
   item at a time on the server, waits for each to be running (and healthy, if it has a healthcheck), and stops at
   the first failure with that item's logs and failed activity, in one call. Databases and core infrastructure
   need `confirm=true` there: only after the user approved them. Without it (or for a single item), per item:
   1. `["containers", "update", "<name>"]` (this can take minutes while the image pulls).
   2. Verify: `["containers", "get", "<name>"]`. The state should be running, and the health healthy if a
      healthcheck exists. `health: starting` is not done yet: check again before moving on.
   3. Check for errors **from this run only**: use the `activityId` the update returned (`["activities", "get",
      "<id>"]`), or `["activities", "list", "--status", "failed", "--limit", "10"]` and keep only entries whose
      `resourceName` is this item and whose `startedAt` is after you started. Older failures (scans, image
      checks, other days) are not this run's; mention them separately at most.
   4. Report the result. If anything failed or the item isn't healthy, **stop**, show the error, and ask how to
      proceed before touching the next one.
   Each update result names the `previousImage` and how to roll back; keep it in the summary.
5. For containers that belong to a compose project, it's often better to update the whole stack. Offer `["projects", "upgrade", "<project>"]` or `["projects", "redeploy", "<project>"]`, but only with explicit approval for that project.

## Finish
- Summarise what was updated (old -> new version), what was skipped and why, and anything that failed.
- Offer to write a short update log to the user's notes or documentation tool, if one is connected: date,
  environment, each item with old -> new image/version and its previous image (for a rollback), skipped or
  blocked items with the reason, and failures. Write it only if they say yes.
