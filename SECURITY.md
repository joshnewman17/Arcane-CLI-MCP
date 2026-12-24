# Security policy

arcane-cli-mcp can start, stop, update and delete containers on the Docker hosts your Arcane instance
manages. Treat a deployment of it like any other admin interface.

## Project status

This is an experimental project, built with AI assistance and meant primarily for test and lab environments.
Its safety features (secret redaction, the command policy and the `confirm=true` flow) haven't been fully
tested, so don't rely on them as the only protection for production systems or secrets. Reports of gaps in
them are welcome.

## Reporting a vulnerability

Please report security issues privately through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
(the **Report a vulnerability** button on this repository's **Security** tab), not in a public issue or pull
request. Include the version or commit, how to reproduce it, and what an attacker could do with it.

Things that are in scope include, for example:

- a way to run a command the policy layer should block, or to skip `confirm=true`;
- secrets (the Arcane API key, the MCP token, values from a project `.env`, credentials in container
  environments or logs) leaking through tool output or the audit log;
- authentication bypasses in bearer-token, Cloudflare Access or dual mode (`MCP_AUTH_TOKEN_WITH_ACCESS`), or a
  bearer caller escaping `MCP_AUTH_TOKEN_READONLY`;
- reading or writing files inside the MCP container through a tool argument.

Background tasks (`TASKS_ENABLED`) are in scope too: a task created before a command's checks pass, or a task id that answers for a caller other than the one who started it.

This is a personal project maintained in spare time, so responses are best effort.

## Supported versions

Only the latest commit on `main` and the `latest` image built from it receive fixes.

## Deploying it safely

- Give it a **scoped, non-admin** Arcane API key. The Arcane role is the real security boundary; this server's
  policy layer is defence in depth on top of it (see the README's safety model).
- Never expose the HTTP endpoint without authentication: set `MCP_AUTH_TOKEN`, or use Cloudflare Access mode
  (`CF_ACCESS_TEAM_DOMAIN` + `CF_ACCESS_AUD`).
- Dual mode (`MCP_AUTH_TOKEN_WITH_ACCESS=true`) adds a second way in: requests that reach the container with no
  Access header are accepted with the bearer token alone. A request that carries an Access header must pass the
  JWT check, with no fallback to the token. Keep the port reachable only from the networks that need it, give
  agents `MCP_AUTH_TOKEN_READONLY=true`, and tell callers apart by the audit log's `user` (`token:<label>` for
  bearer calls). The server strips every client-supplied `x-arcane-cli-mcp-*` header, so a client can't claim an
  identity or clear its read-only flag.
- Keep the hardening from the example compose file: read-only root filesystem, tmpfs `/tmp`, all capabilities
  dropped, `no-new-privileges`.
- Use `ARCANE_MCP_READONLY=true` for a look-but-don't-touch setup, and `LOGS_ENABLED=false` or `LOGS_EXCLUDE`
  if container logs could hold secrets that redaction can't recognise.
- Approval forms (`APPROVAL_FORMS`) only help when a person answers them. Some agent clients and automation
  answer elicitation requests themselves, and clients without forms fall back to `confirm=true` unless you set
  `APPROVAL_FORMS=required`. Treat forms as one more layer, not a replacement for a scoped key.
- With `PUBLIC_URL` set, `/env-entry/<token>` pages accept secrets for a project's `.env` or one Arcane global
  secret (`arcane_global_secret`; the page names it and says whether it creates or replaces it). In bearer-token mode
  the one-time token in the link is the only credential, so anyone who gets an unused, unexpired link can
  write those values (and only those) once. Prefer Cloudflare Access mode (or dual mode, which keeps these
  pages behind the Access login), where the link also needs the requester's Access login, and keep
  `SECRET_LINK_TTL_S` short. The agent chooses which names a page asks
  for, and may include one that is already set; the page marks those, so only type a value there if you mean
  to replace it.
- Keep `ARCANE_MCP_STATE_DIR` on a tmpfs (the image's default, under the compose file's tmpfs `/tmp`). It holds
  the CLI config with the API key and the short-lived copies of `.env` files handed to arcane-cli; the server
  warns at startup when it is on a disk filesystem.
- Keep secrets in your Arcane project `.env` or a Docker secret (`ARCANE_API_KEY_FILE`), never in git.
