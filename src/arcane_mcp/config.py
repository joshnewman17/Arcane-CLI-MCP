"""Environment-variable configuration for the server.

The arcane-cli itself has no documented environment variables (as of v2.17.x).
It reads a YAML config file (default ``~/.config/arcanecli.yml``) with keys such
as ``server_url``, ``api_key`` and ``default_environment``, and accepts
``--config <path>`` to point at a different file. So at startup we write a
private config file from ARCANE_URL / ARCANE_API_KEY and pass ``--config`` on
every invocation. See https://getarcane.app/docs/reference/cli/config
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml


class ConfigError(ValueError):
    pass


MIN_AUTH_TOKEN_CHARS = 24
# Placeholders from .env.example and the docs: a server running with one is effectively unprotected.
_PLACEHOLDER_TOKENS = {"replace_with_a_long_random_string", "changeme", "change_me", "secret", "token"}


def _bool(value: str | None, default: bool = False) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, value: str | None, default: int) -> int:
    if value is None or value.strip() == "":
        return default
    try:
        parsed = int(value)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {value!r}") from exc
    if parsed <= 0:
        raise ConfigError(f"{name} must be positive")
    return parsed


@dataclass(frozen=True)
class Settings:
    arcane_url: str
    arcane_api_key: str = field(repr=False)
    default_env: str = "0"
    host: str = "0.0.0.0"
    port: int = 8080
    auth_token: str | None = field(default=None, repr=False)
    readonly: bool = False
    max_output_chars: int = 40000
    default_timeout_s: int = 120
    long_timeout_s: int = 1800
    cli_path: str = "arcane-cli"
    # Arcane v2 and v3 need different CLIs (see compat.py). When set, the server's major version
    # picks between them; cli_path stays as the single-binary fallback.
    cli_path_v2: str | None = None
    cli_path_v3: str | None = None
    cli_generation: str = "auto"  # "auto" (ask the server), "2" or "3"
    state_dir: Path = Path(tempfile.gettempdir()) / "arcane-cli-mcp"
    audit_log_path: Path | None = Path("/data/audit.log")
    verify_tls: bool = True
    # Cloudflare Access: when both are set, every MCP request must carry a valid Access JWT.
    # HTTP mode refuses to start with no authentication unless this is set (ALLOW_NO_AUTH).
    allow_no_auth: bool = False
    access_team_domain: str | None = None
    access_aud: str | None = None
    # Dual mode: in Access mode, also accept the bearer token on requests that carry no Access header (e.g. an
    # agent on the LAN calling the container directly). Bearer calls are attributed to token:<auth_token_user>
    # and, with auth_token_readonly, run read-only whatever `readonly` says.
    auth_token_with_access: bool = False
    auth_token_user: str = "bearer-token"
    auth_token_readonly: bool = False
    # The MCP server's own deployment, so mutating commands can't restart it mid-call.
    self_project: str | None = "arcane-cli-mcp"
    self_containers: tuple[str, ...] = ("arcane-cli-mcp", "arcane-cli-mcp-tunnel")
    self_env: str | None = None  # defaults to default_env
    # arcane_logs: log text can hold secrets no pattern recognises, so it can be switched off or
    # kept away from specific containers (case-insensitive names).
    logs_enabled: bool = True
    logs_exclude: tuple[str, ...] = ()
    # MCP Apps: render the boards as interactive views in hosts that support them. Off, the same
    # tools stay and answer with text (plus structured content) only.
    ui_enabled: bool = True
    # Skills over MCP (io.modelcontextprotocol/skills): serve the playbooks as skills in hosts that
    # support it. Off, arcane_playbook and the per-playbook prompts still serve the same files.
    skills_enabled: bool = True
    # MCP tasks: long commands (redeploys, builds, scans) run in the background for clients that declared
    # io.modelcontextprotocol/tasks; tasks_ttl_s is how long a task and its result can be polled.
    tasks_enabled: bool = True
    tasks_ttl_s: int = 7200
    # arcane_env_copy / arcane_container_convert / arcane_container_cutover: move env values between
    # projects and containers server-side (values never reach the agent). Off, the three tools aren't offered.
    env_copy_enabled: bool = True
    # Approval forms (MCP elicitation) for writes the policy marks for confirmation: auto (a form where the
    # client supports one, the confirm=true flow elsewhere), required (a form or nothing) or off.
    # Default off for now: forms stack on top of the client's own tool-permission prompt and get lost when
    # several are pending (see "Approval forms" in the README).
    approval_forms: str = "off"
    # arcane_env_fill: non-secret settings in a form and secrets on the one-time /env-entry/ page. Separate from
    # approval_forms so these keep working while approval forms are off: auto, required (forms or nothing) or off.
    env_fill_forms: str = "auto"
    # The MCP's own public base URL (the tunnel hostname, e.g. https://arcane-mcp.example.com). Needed for the
    # one-time secret-entry links of arcane_env_fill and arcane_global_secret; without it secrets are filled in
    # the Arcane UI.
    public_url: str | None = None
    # Where people open Arcane in a browser, for links into its UI (defaults to ARCANE_URL).
    arcane_ui_url: str | None = None
    secret_link_ttl_s: int = 600
    # arcane_docs: reads the upstream docs repository on GitHub (outbound internet needed).
    docs_enabled: bool = True
    docs_cache_ttl_s: int = 3600
    docs_repo: str = "getarcaneapp/website"
    docs_ref: str = "main"
    github_token: str | None = field(default=None, repr=False)
    # Updates board: an "update available" flag checked longer ago than this is marked unverified.
    update_stale_minutes: int = 60
    # arcane_update_sequence: how long to wait for each item to be running (and healthy) after its update.
    update_health_timeout_s: int = 120

    @property
    def access_enabled(self) -> bool:
        return bool(self.access_team_domain and self.access_aud)

    @property
    def dual_auth(self) -> bool:
        """Access mode that also accepts MCP_AUTH_TOKEN on requests without an Access header."""
        return self.access_enabled and self.auth_token_with_access and bool(self.auth_token)

    @property
    def cli_config_path(self) -> Path:
        return self.state_dir / "arcanecli.yml"

    @property
    def cli_home(self) -> Path:
        # HOME for the CLI subprocess, so auth.json etc. land somewhere private.
        return self.state_dir / "home"

    def secrets(self) -> list[str]:
        """Values that must never appear in logs or tool output."""
        return [s for s in (self.arcane_api_key, self.auth_token, self.github_token) if s]


def load_settings(env: dict[str, str] | None = None) -> Settings:
    env = dict(os.environ if env is None else env)

    url = env.get("ARCANE_URL", "").strip().rstrip("/")
    key = env.get("ARCANE_API_KEY", "").strip()
    key_file = env.get("ARCANE_API_KEY_FILE", "").strip()
    if not key and key_file:
        try:
            key = Path(key_file).read_text().strip()
        except OSError as exc:
            raise ConfigError(f"cannot read ARCANE_API_KEY_FILE: {exc.strerror}") from exc
    if not url:
        raise ConfigError("ARCANE_URL is required")
    if not url.startswith(("http://", "https://")):
        raise ConfigError("ARCANE_URL must start with http:// or https://")
    if not key:
        raise ConfigError("ARCANE_API_KEY (or ARCANE_API_KEY_FILE) is required")
    url_path = urlsplit(url).path
    if url_path.rstrip("/").endswith(("/dashboard", "/login", "/settings", "/environments")):
        # A URL copied from the browser points at a UI page; the API lives at <base>/api.
        raise ConfigError(
            f"ARCANE_URL ends in a web UI path ({url_path!r}); use the base URL of the instance instead"
        )
    if url_path:
        logging.getLogger("arcane_mcp").warning(
            "ARCANE_URL has a path (%s); arcane-cli will call %s/api/... - make sure that is right", url_path, url
        )

    team = env.get("CF_ACCESS_TEAM_DOMAIN", "").strip() or None
    aud = env.get("CF_ACCESS_AUD", "").strip() or None
    if bool(team) != bool(aud):
        raise ConfigError("set both CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD, or neither")

    auth_token = env.get("MCP_AUTH_TOKEN", "").strip() or None
    with_access = _bool(env.get("MCP_AUTH_TOKEN_WITH_ACCESS"))
    token_user_raw = env.get("MCP_AUTH_TOKEN_USER", "").strip()
    token_user = token_user_raw or "bearer-token"
    token_readonly = _bool(env.get("MCP_AUTH_TOKEN_READONLY"))
    if with_access:
        if not (team and aud):
            raise ConfigError("MCP_AUTH_TOKEN_WITH_ACCESS=true needs Cloudflare Access mode "
                              "(CF_ACCESS_TEAM_DOMAIN + CF_ACCESS_AUD); without Access, MCP_AUTH_TOKEN alone is "
                              "already the bearer mode")
        if not auth_token:
            raise ConfigError("MCP_AUTH_TOKEN_WITH_ACCESS=true needs MCP_AUTH_TOKEN "
                              "(generate one with: openssl rand -hex 32)")
    elif token_user_raw or token_readonly:
        logging.getLogger("arcane_mcp").warning(
            "MCP_AUTH_TOKEN_USER / MCP_AUTH_TOKEN_READONLY only apply with MCP_AUTH_TOKEN_WITH_ACCESS=true "
            "and are ignored (for a read-only server use ARCANE_MCP_READONLY=true)")
    if with_access and not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", token_user):
        raise ConfigError("MCP_AUTH_TOKEN_USER must be 1-64 letters, digits, dots, dashes or underscores "
                          "(for example hermes)")
    # The token is the credential in bearer mode and on dual mode's bearer path, so it has to be a real one.
    if auth_token and (not (team and aud) or with_access):
        if auth_token.lower() in _PLACEHOLDER_TOKENS or "replace" in auth_token.lower():
            raise ConfigError("MCP_AUTH_TOKEN is still the example placeholder; generate one with: openssl rand -hex 32")
        if len(auth_token) < MIN_AUTH_TOKEN_CHARS:
            raise ConfigError(f"MCP_AUTH_TOKEN must be at least {MIN_AUTH_TOKEN_CHARS} characters "
                              "(generate one with: openssl rand -hex 32)")

    audit = env.get("AUDIT_LOG_PATH", "/data/audit.log").strip()
    cli_path = env.get("ARCANE_CLI_PATH", "").strip() or shutil.which("arcane-cli") or "arcane-cli"
    cli_path_v2 = env.get("ARCANE_CLI_PATH_V2", "").strip() or shutil.which("arcane-cli-v2")
    cli_path_v3 = env.get("ARCANE_CLI_PATH_V3", "").strip() or shutil.which("arcane-cli-v3")
    cli_generation = (env.get("ARCANE_CLI_GENERATION", "auto").strip().lower().lstrip("v")) or "auto"
    if cli_generation not in ("auto", "2", "3"):
        raise ConfigError("ARCANE_CLI_GENERATION must be auto, 2 or 3")

    approval_forms = env.get("APPROVAL_FORMS", "off").strip().lower() or "off"
    if approval_forms not in ("auto", "required", "off"):
        raise ConfigError("APPROVAL_FORMS must be auto, required or off")
    env_fill_forms = env.get("ENV_FILL_FORMS", "auto").strip().lower() or "auto"
    if env_fill_forms not in ("auto", "required", "off"):
        raise ConfigError("ENV_FILL_FORMS must be auto, required or off")
    public_url = env.get("PUBLIC_URL", "").strip().rstrip("/") or None
    if public_url and not re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d+)?(/[A-Za-z0-9._~/-]*)?", public_url):
        raise ConfigError("PUBLIC_URL must be a plain http(s) URL such as https://arcane-mcp.example.com")
    ui_url = env.get("ARCANE_UI_URL", "").strip().rstrip("/") or None
    if ui_url and not ui_url.startswith(("http://", "https://")):
        raise ConfigError("ARCANE_UI_URL must start with http:// or https://")

    docs_repo = env.get("DOCS_REPO", "getarcaneapp/website").strip() or "getarcaneapp/website"
    docs_ref = env.get("DOCS_REF", "main").strip() or "main"
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", docs_repo):
        raise ConfigError("DOCS_REPO must look like owner/name")
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", docs_ref) or ".." in docs_ref:
        raise ConfigError("DOCS_REF must be a branch, tag or commit name")

    return Settings(
        arcane_url=url,
        arcane_api_key=key,
        default_env=env.get("ARCANE_DEFAULT_ENV", "0").strip() or "0",
        host=env.get("MCP_HOST", "0.0.0.0").strip() or "0.0.0.0",
        port=_int("MCP_PORT", env.get("MCP_PORT"), 8080),
        auth_token=auth_token,
        allow_no_auth=_bool(env.get("ALLOW_NO_AUTH")),
        readonly=_bool(env.get("ARCANE_MCP_READONLY")),
        max_output_chars=_int("MAX_OUTPUT_CHARS", env.get("MAX_OUTPUT_CHARS"), 40000),
        default_timeout_s=_int("DEFAULT_TIMEOUT_S", env.get("DEFAULT_TIMEOUT_S"), 120),
        long_timeout_s=_int("LONG_TIMEOUT_S", env.get("LONG_TIMEOUT_S"), 1800),
        cli_path=cli_path,
        cli_path_v2=cli_path_v2,
        cli_path_v3=cli_path_v3,
        cli_generation=cli_generation,
        state_dir=Path(env.get("ARCANE_MCP_STATE_DIR", "").strip() or Path(tempfile.gettempdir()) / "arcane-cli-mcp"),
        audit_log_path=Path(audit) if audit else None,
        verify_tls=_bool(env.get("ARCANE_VERIFY_TLS"), default=True),
        access_team_domain=team,
        access_aud=aud,
        auth_token_with_access=with_access,
        auth_token_user=token_user,
        auth_token_readonly=token_readonly and with_access,
        self_project=env.get("SELF_PROJECT", "arcane-cli-mcp").strip() or None,
        self_containers=tuple(
            c.strip() for c in env.get("SELF_CONTAINERS", "arcane-cli-mcp,arcane-cli-mcp-tunnel").split(",") if c.strip()
        ),
        self_env=env.get("SELF_ENV", "").strip() or None,
        logs_enabled=_bool(env.get("LOGS_ENABLED"), default=True),
        logs_exclude=tuple(c.strip().lower() for c in env.get("LOGS_EXCLUDE", "").split(",") if c.strip()),
        ui_enabled=_bool(env.get("UI_ENABLED"), default=True),
        skills_enabled=_bool(env.get("SKILLS_ENABLED"), default=True),
        tasks_enabled=_bool(env.get("TASKS_ENABLED"), default=True),
        tasks_ttl_s=_int("TASKS_TTL_S", env.get("TASKS_TTL_S"), 7200),
        env_copy_enabled=_bool(env.get("ENV_COPY_ENABLED"), default=True),
        approval_forms=approval_forms,
        env_fill_forms=env_fill_forms,
        public_url=public_url,
        arcane_ui_url=ui_url,
        secret_link_ttl_s=_int("SECRET_LINK_TTL_S", env.get("SECRET_LINK_TTL_S"), 600),
        docs_enabled=_bool(env.get("DOCS_ENABLED"), default=True),
        docs_cache_ttl_s=_int("DOCS_CACHE_TTL_S", env.get("DOCS_CACHE_TTL_S"), 3600),
        docs_repo=docs_repo,
        docs_ref=docs_ref,
        github_token=env.get("GITHUB_TOKEN", "").strip() or None,
        update_stale_minutes=_int("UPDATE_STALE_MINUTES", env.get("UPDATE_STALE_MINUTES"), 60),
        update_health_timeout_s=_int("UPDATE_HEALTH_TIMEOUT_S", env.get("UPDATE_HEALTH_TIMEOUT_S"), 120),
    )


MEMORY_FS = {"tmpfs", "ramfs"}


def filesystem_type(path: Path, mounts: str = "/proc/self/mounts") -> str | None:
    """The type of the filesystem ``path`` lives on (Linux only; None when it can't be told)."""
    try:
        lines = Path(mounts).read_text().splitlines()
    except OSError:
        return None
    target, best, kind = str(path.resolve()), -1, None
    for line in lines:
        parts = line.split()
        if len(parts) < 3:
            continue
        point = parts[1].replace("\\040", " ")
        inside = target == point or target.startswith(point.rstrip("/") + "/")
        if inside and len(point) > best:
            best, kind = len(point), parts[2]
    return kind


def warn_if_state_on_disk(settings: Settings, mounts: str = "/proc/self/mounts") -> bool:
    """Log a warning when the state dir isn't in memory: the CLI config (API key) and the short-lived
    files that carry a project's .env to arcane-cli are written there. Returns True when it warned."""
    kind = filesystem_type(settings.state_dir, mounts)
    if kind is None or kind in MEMORY_FS:
        return False
    logging.getLogger("arcane_mcp").warning(
        "ARCANE_MCP_STATE_DIR %s is on a %s filesystem, not tmpfs: the CLI config (with the API key) and "
        "temporary copies of project .env files are written there. Mount a tmpfs at it (the example compose "
        "file mounts one at /tmp).", settings.state_dir, kind)
    return True


def write_cli_config(settings: Settings) -> Path:
    """Write the arcane-cli YAML config (0600) and return its path."""
    settings.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    settings.cli_home.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(settings.state_dir, 0o700)
    path = settings.cli_config_path
    body = yaml.safe_dump(
        {
            "server_url": settings.arcane_url,
            "api_key": settings.arcane_api_key,
            "default_environment": settings.default_env,
            "log_level": "warn",
        },
        sort_keys=False,
    )
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(body)
    os.chmod(path, 0o600)
    return path
