# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`arcane-cli-mcp` (Python ≥3.12, package `arcane_mcp`) is an MCP server that lets an agent manage a Docker homelab through [Arcane](https://getarcane.app). It wraps the official `arcane-cli` binary (pinned in the `Dockerfile`) and talks to the Arcane REST API directly for the few things the CLI can't do. The README is the full user-facing reference (tools, env vars, deployment, Cloudflare Access).

## Commands

```bash
python -m venv .venv && .venv/bin/pip install -e ".[dev]"   # setup
.venv/bin/pytest -q                                          # whole suite (no network, no real arcane-cli needed)
.venv/bin/pytest tests/test_policy.py -q                     # one file
.venv/bin/pytest tests/test_docs.py::test_search_ranks_and_snippets   # one test
ARCANE_IT=1 .venv/bin/pytest -m integration                  # opt-in, needs a real Arcane instance
.venv/bin/arcane-cli-mcp --transport stdio                   # run locally (needs ARCANE_URL, ARCANE_API_KEY)
```

There is no linter or formatter configured. CI (`.github/workflows/image.yml`) runs `pytest -q` and, on push, builds and pushes the multi-arch image to GHCR.

## Architecture

`server.py:build_server` is the single composition root. It builds the shared pieces (`Redactor`, `AuditLog`, `CliRunner`, `ApiClient`, `DocsClient`, `LogCollector`, `ComposeEditor`, `Playbooks`) and registers each tool inside it. Every tool handler runs through `as_caller`, which attaches the verified user (from the `x-arcane-cli-mcp-user` header set by `AuthMiddleware`) to audit records. Tools are registered conditionally: `arcane_logs` needs `LOGS_ENABLED`, `arcane_docs` needs `DOCS_ENABLED`, `arcane_playbook` needs bundled playbooks.

The pieces that take more than one file to understand:

- **Command policy (`policy.py` → `cli.py`).** `arcane_run` never passes agent input straight to the CLI. `policy.evaluate` sanitises flags (strips `--yes/--force/--json/--output`, rejects flags that read local files), then checks `BLOCKED` → read-only mode (`READONLY` allowlist) → `CONFIRM`/`CONFIRM_VERBS`. Without `confirm=true` a destructive command returns `needs_confirmation` and does nothing. `CliRunner` adds `--json`, the environment flag (`--env`, or `--agent` on Arcane v3) and (only on confirm) `--yes` itself, and also detects `self_target` (commands that would restart this server's own project/containers). `policy.KNOWN_COMMANDS` must match `tests/fixtures/cli-commands.txt` exactly, so every CLI bump forces a review of new commands (see "Upgrading the pinned CLIs" in the README).
- **Arcane v2 / v3 (`compat.py`).** The server's major version picks the CLI binary (`ARCANE_CLI_PATH_V2/V3`) and everything that differs: `--env` vs `--agent`, the `environments` vs `agents` command group, and `/api/environments` vs `/api/agents` (`ApiClient` rewrites paths, `CliRunner.env_args` builds the flag). One `Compat` is shared by `CliRunner` and `ApiClient`; detection uses the public `GET /api/version` with a route probe as fallback, and is cached for 5 minutes. v3 without `--agent` fans out to every agent, so environment-scoped commands must always get it; `policy.NON_ENV_GROUPS_V3` lists the global groups that must not (notably `admin`, whose commands have their own `--agent` flag). `policy.KNOWN_COMMANDS` is the union of `tests/fixtures/cli-commands-v2.txt` and `-v3.txt`.
- **Output shaping.** `compact.py` reduces list output to short per-item summaries, `cli.fit_output`/`truncate_text` cap everything at `MAX_OUTPUT_CHARS`, and `audit.Redactor` scrubs secrets from all output and audit lines. New tools that return external text should go through the same three.
- **Two HTTP clients with different trust.** `ApiClient` only does validated `GET /api/...` against the user's Arcane instance with its API key. `DocsClient` (`docs.py`) talks only to `api.github.com` and `raw.githubusercontent.com` (host allowlist, no redirects) to read the upstream docs repo; its output is third-party text and is labelled as such. Both accept an `httpx` `transport=` for tests.
- **Playbooks double as plugin skills.** `skills/<name>/SKILL.md` is the single source: the Claude plugin (`.claude-plugin/`) ships them as skills, and `playbooks.py` serves the same files over MCP (the `arcane_playbook` tool plus one prompt each). The wheel/Docker image bundle `skills/` (see `force-include` in `pyproject.toml` and `COPY skills` in the `Dockerfile`).
- **Screens and views (`screens/` + `ui/`).** `arcane_status_board`, `arcane_updates_board`, `arcane_vuln_board`, `arcane_disk_board` and `arcane_project_view` are registered through `_view` in `server.py` (an `Apps` tool linked to a `ui://` resource). Each `screens/<name>.py` has `collect()` (JSON payload) and `render_text()` (text fallback) and only runs read-only commands via `screens/_common.run_ro`. A view is `ui/<name>.html` with `/*@shared-css*/` and `/*@shared-js*/` markers that `ui.load_view` replaces with `_shared.css` / `_shared.js` (exactly once each, or it raises); the shared bridge holds the only `tools/call`. Rules `tests/test_views.py` enforces: views may only call their own tool (`const TOOL`), render with `textContent`, load nothing, and hand-offs never run anything from the view (the server builds them with `_common.handoff`; the view shows them, copies them, or, where the host advertises `message.text`, posts one as a `ui/message` user message when its action button (labelled by the server, command behind "Show command") is clicked, from `handoffBlock` in `_shared.js`, the single permitted use, so Claude and the server's confirmation rules still decide; no `confirm`/`allow_self` and no other `ui/message`, `ui/open-link` or model-context call in any view; `needs_input` templates and blocked/self hand-offs get no Send button; `tests/test_views.py` and `tests/test_view_handoff_js.py`, which runs the shared script under node, enforce this). New screen: add it to `VIEWS` in `test_views.py`, `SCREENS` in `test_screens.py`, the tool-name sets in `test_server.py` and `test_skills.py`, and the README tables.
- **Background tasks (`tasks.py`).** The `Tasks` extension (`io.modelcontextprotocol/tasks`) intercepts `arcane_run` and `arcane_image_build` for clients that declared it on the 2026-07-28 protocol. The handler runs in the background; a task is created only when it enters `tasks.background_job()`, which sits right before the long subprocess, after every policy/confirm/self-target check. If the handler returns first, the answer goes back inline. Inside a job `CliRunner.exec` uses `tasks.run_cancellable` (Popen) so `tasks/cancel` can stop it. A new long-running tool needs a `background_job()` at its commit point and its name in `tasks.TASK_TOOLS`. Records are in SQLite under the state dir, bound to the verified user.
- **Auth.** HTTP mode is protected by `MCP_AUTH_TOKEN` (bearer) or Cloudflare Access (`access.py` verifies the Access JWT); `/healthz` is the only unauthenticated route. At startup `config.write_cli_config` writes a private `arcanecli.yml` (0600) under `ARCANE_MCP_STATE_DIR` and the CLI subprocess runs with a private `HOME` and no secrets in its environment.

## Conventions that tests enforce

- Tool names live in hardcoded sets in `tests/test_server.py` (`test_lists_tools_with_examples`) and `tests/test_skills.py` (`TOOLS`). Adding, renaming or removing a tool means updating both, plus the README Tools table.
- Every tool description must contain "Example" (except `arcane_playbook`), and `test_skills.py` fails if a `SKILL.md` names an unknown `arcane_*` tool or isn't linked from the README.
- The `image` job in `.github/workflows/image.yml` must stay identical to `skills/arcane-github-deploy/templates/github-workflow.yml`.
- New settings follow `config.py`'s pattern (`Settings` dataclass field + `load_settings` + `.env.example` + README env table). The compose example runs the container with `read_only: true`, so caches stay in memory or under `ARCANE_MCP_STATE_DIR`.
