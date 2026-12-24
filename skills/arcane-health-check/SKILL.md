---
name: arcane-health-check
description: One read-only pass over a homelab managed by Arcane - environment status, failed activities and jobs in the last 24 hours, unhealthy or stopped containers, and pending updates - summarised as a short morning report. Use when the user asks "is everything OK", for a health check, a status report, or a scheduled/morning check of their Docker hosts.
---

# Homelab health check with Arcane

Tools: `arcane_environments`, `arcane_run`, `arcane_cli_help`, `arcane_check` (arcane-cli-mcp server).

## Ground rules
- **Read-only.** Make no changes. If something needs fixing, report it and name the skill that handles it
  (arcane-project-triage, arcane-safe-updates, arcane-disk-cleanup, arcane-vuln-review, arcane-image-patching).
- Answer in text. This is a report, often a scheduled one: don't open the interactive boards for it.
- Keep calls compact (the default). Use the server-side filters instead of pulling full lists.
- Report problems first. A healthy item is one line in the summary, not a paragraph.

## Steps
1. **Environments.** `arcane_environments`. Note any environment that isn't `online`, and skip it for the rest.
   Run steps 2-6 for each online environment, passing `env_id` (the id or the name).
2. **Failed activity, last 24h, without the noise.**
   `{"args": ["activities", "list", "--status", "failed", "--limit", "20"], "exclude_types": ["job_run", "image_update_check"]}`.
   Keep entries whose `startedAt`/`lastAt` is within 24 hours. Group repeats (compact output already folds
   consecutive duplicates into `repeated`).
3. **Jobs.** `["jobs", "list"]`. Report any job whose `lastRun.status` is `failed` or `partial`, with its message and
   `failures` (e.g. an image-update check that's `partial` because one registry denied access: name the image).
   **Vulnerability Scan** (`vulnerability-scan`) counts too: a `partial` or `failed` run means some images went
   unscanned, so the vulnerability counts under-report. If the message or `failures` say `failed to download vulnerability
   DB` / `DB error` / `OCI artifact error`, report it as its own cause: Trivy couldn't fetch its database (usually
   rate limiting on the DB registry). The fix is in the Arcane UI (Settings > Security): switch **Trivy DB Registry**
   between ghcr.io and docker.io, or set a **Trivy Server URL**. `arcane_check {"what": "vulns"}` shows the same job status and
   lists the images whose scan failed.
   **Image Auto Patch** (`auto-patch`) counts too: a `failed` or `partial` last run means images went unpatched.
   Don't list its failures one by one: call `arcane_check {"what": "patching", "env_id": "<env>", "format": "json"}` once and report its
   `failure_groups` (cause and count, non-retryable first) and its pending patch deployments (`counts.pending`),
   which wait for someone to approve or reject them. A `containerd_store` group, or the job's
   `unmetPrerequisites`, means nothing patches at all. `repo_lag` and `interrupted` alone are routine.
   Also list jobs that are disabled by `unmetPrerequisites` **only** where it matters for this report, chiefly
   **Auto Update** (when it's off, nothing updates automatically even though containers show `autoUpdate: true`).
4. **Containers.**
   - Unhealthy: `{"args": ["containers", "list", "--all"], "filter_state": "running"}` and pick out `health: unhealthy`
     or `health: starting` that has been starting for long.
   - Stopped unexpectedly: `{"args": ["containers", "list", "--all"], "filter_state": "exited"}`. Note which belong to a
     project whose other services are running (likely a real failure) versus whole stopped projects (likely intentional).
   - Restarting: `"filter_state": "restarting"`.
   **Repeated update failures.** In the failed activity from step 2, look for `auto_update` (and redeploy) entries
   for the same `resourceName` on more than one run. A project that fails every auto-update run is stuck, not
   unlucky: often a container-name conflict (`The container name "/x" is already in use`) or a stopped project.
   Report it once with the cause; `arcane_check {"what": "updates"}` shows the same item as blocked.
5. **Pending updates.** `{"args": ["containers", "list", "--all"], "filter_has_update": true}`. Count them and name the
   notable ones (databases, moving tags like `:latest`/`:nightly`, the reverse proxy). Mention containers with
   `image_untagged: true`: Arcane can't tell whether they're current.
6. **Arcane itself.** `["version"]`: `updateAvailable` says whether a newer Arcane release exists. (Don't use
   `system upgrade --check`; its `canUpgrade` only means the upgrade mechanism works.)

## Report
A compact report, worst first:

```
Homelab health — <date>
⚠ Needs attention
- <env>: <container> unhealthy for 3h (project <p>) → arcane-project-triage
- <env>: job "Image Update Watcher" partial: registry denied for <image>
- <env>: 2 failed deploys since 06:10 (<project>)
- <env>: mealie-app fails every auto-update: container name "mealiev1" already in use
- <env>: Vulnerability Scan partial, 4 of 7 images unscanned: Trivy DB download failed → switch Trivy DB Registry
- <env>: Image Auto Patch partial (2 patched, 22 failed: 9 local_build, 6 unsupported_os, ...); 1 patch deployment
  pending approval → arcane-image-patching
ℹ FYI
- 14 containers have updates (2 databases, 3 on :latest); Auto Update job is disabled
- Arcane v2.17.0, no newer release
✓ OK: 3 environments online, no other failures
```

If everything is fine, say so in two or three lines. Offer the follow-up skill for each problem rather than acting.
For a scheduled run, keep the same format so day-to-day changes stand out.
