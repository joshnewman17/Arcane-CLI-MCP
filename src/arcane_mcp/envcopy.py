"""Copy environment values between projects and containers, and turn a standalone container into a project,
without the values ever leaving this server.

Three tools share one rule: **the values are read and written here, on the server, and never appear in a tool
result, an error, a preview, the audit log or a board.** The agent sees variable names, what happens to each
one (added, overwritten, skipped, unchanged) and whether a value is set or empty. That lets an agent move a
database password from an Unraid container into an Arcane project without the password passing through chat.

- ``copy`` (``arcane_env_copy``): from a project's ``.env`` or a container's environment, to a project's
  ``.env`` (``projects update --env-file``, not redeployed) or a STANDALONE container's environment
  (``containers edit --file``, which recreates it). Pick keys by name or take all; existing keys in the target
  are kept unless ``overwrite`` names them (or is true).
- ``convert`` (``arcane_container_convert``): build a compose project from a standalone container's settings
  (image, ports, volumes, networks with static IPs, restart policy, labels, limits). Every environment variable
  becomes ``KEY: ${KEY}`` in the compose file and its value goes into the project's ``.env`` server-side. The
  project is created but not deployed, and the original container is left alone.
- ``cutover`` (``arcane_container_cutover``): the separately confirmed switch: stop the old container, bring the
  project up, and put the old container back if the project doesn't come up. ``rollback=true`` undoes it.

How the guarantee is kept:

- Results are built from variable names and fixed text only. CLI stdout of a write (which may echo the whole
  container config) is never returned, and stderr goes through a redactor seeded with every value read in the
  call (``Redactor(settings.secrets() + values)``) before the normal one.
- ``_seal`` serialises each result and audit record and, if any value read in the call (4+ characters) still
  shows up, replaces it with a fixed error. Shorter values (``1``, ``yes``) can't be told apart from ordinary
  text and aren't secrets.
- The MCP server's own project and containers can't be a source (their env holds this server's API key) or a
  target, and a value equal to one of this server's own secrets is never copied.

Limits: Arcane's container API doesn't report devices, ulimits, shm_size, sysctls, extra_hosts, DNS settings,
logging or runtimes (Unraid's "Extra Parameters"), so ``convert`` can't carry them and says so.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml

from .caller import effective_readonly
from . import hostsafety
from .audit import REDACTED, AuditLog, Redactor
from .cli import CliRunner, clean_error, parse_json
from .compose_edit import ComposeEditor, is_secret_name
from .inline import InlineTools

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_PROJECT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_SERVICE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
_ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")  # what Docker accepts in a container env
_VAR_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")  # what a compose .env / ${VAR} accepts
_PLAIN_VALUE = re.compile(r"^[A-Za-z0-9_./:@,+=%-]*$")
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=(.*)$")
_VAR_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)|\$([A-Za-z_][A-Za-z0-9_]*)")
_HEX_VOLUME = re.compile(r"^[0-9a-f]{64}$")
_MAC = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")
MIN_SEAL_CHARS = 4
# Values too common to be secrets; sealing them would withhold ordinary results ("ok": true).
_COMMON_VALUES = frozenset(
    "true false yes no on off none null nil enabled disabled enable disable info debug warn warning error trace "
    "verbose production development staging prod dev test local always never auto default unless-stopped utc "
    "bridge host".split())
# Result fields built only from fixed text and names, never from values; not sealed (see _seal).
_BUILT_FIELDS = ("message", "warnings", "notes", "steps", "done", "duration_ms", "exit_code", "sha256")
# Config fields that may carry values: never treated as already-visible structure.
_PRIVATE_FIELDS = frozenset({"environment", "env", "Env", "command", "cmd", "Cmd", "entrypoint", "Entrypoint",
                             "args", "Args", "labels", "Labels", "healthcheck", "Healthcheck", "envContent"})
MAX_KEYS = 200

# Container env that Docker or the image sets, never worth copying from a container.
_RUNTIME_KEYS = frozenset({"PATH", "HOSTNAME", "HOME"})
# Labels that describe the image or the old manager rather than the app.
_DROP_LABEL_PREFIXES = ("org.opencontainers.", "com.docker.compose.", "org.label-schema.")
_DROP_LABELS = frozenset({"net.unraid.docker.managed", "maintainer", "build_version"})
UNRAID_MANAGED = "net.unraid.docker.managed"
# Env that Unraid's Docker manager adds to every container it creates: bookkeeping, not the app's settings.
_UNRAID_KEYS = frozenset({"HOST_OS", "HOST_HOSTNAME", "HOST_CONTAINERNAME"})
_UNRAID_PORT_KEY = re.compile(r"^(?:TCP|UDP)_PORT_\d+$")
# After `projects up`: how long to wait for healthchecks by default and at most, how long a container without
# one must keep running (not restart or exit) to count as up, and how often to look.
HEALTH_TIMEOUT_S = 120
MAX_HEALTH_TIMEOUT_S = 600
SETTLE_S = 15
HEALTH_POLL_S = 3

WITHHELD = ("This result was withheld because it would have shown a copied value. Nothing about the values "
            "is shown through MCP; check the target in the Arcane UI.")


class _Withheld(Exception):
    pass


# -- .env text ---------------------------------------------------------------------------------------


def read_env(text: str) -> tuple[dict[str, str], set[str]]:
    """Variables of a .env text (later lines win) and the names whose value uses ``$`` interpolation.

    Single-quoted values are literal; double-quoted values understand ``\\n``, ``\\t``, ``\\"`` and ``\\\\``;
    unquoted values end at `` #``. An unquoted or double-quoted value with ``$`` in it is interpolated by compose,
    so its stored text isn't the value a container sees: those names are reported separately.
    """
    values: dict[str, str] = {}
    interpolated: set[str] = set()
    for line in (text or "").splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = _ENV_LINE.match(line)
        if not m:
            continue
        key, raw = m.group(1), m.group(2).strip()
        if raw.startswith("'") and raw.count("'") >= 2:
            value = raw[1:raw.index("'", 1)]
            interpolated.discard(key)
        elif raw.startswith('"') and len(raw) >= 2:
            out, i = [], 1
            while i < len(raw) and raw[i] != '"':
                if raw[i] == "\\" and i + 1 < len(raw):
                    out.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(raw[i + 1], "\\" + raw[i + 1]))
                    i += 2
                    continue
                out.append(raw[i])
                i += 1
            value = "".join(out)
            (interpolated.add if "$" in value else interpolated.discard)(key)
        else:
            value = re.split(r"\s+#", raw, maxsplit=1)[0].strip()
            (interpolated.add if "$" in value else interpolated.discard)(key)
        values[key] = value
    return values, interpolated


def env_line(key: str, value: str) -> str | None:
    """``KEY=value`` for a compose .env that reads back as exactly ``value``, or None if it can't be written.

    Plain values stay unquoted; anything else is single-quoted (literal, so ``$`` and ``#`` survive). A value
    with a single quote is double-quoted when it has no ``$``, ``"`` or ``\\``. Newlines can't be stored.
    """
    if not _VAR_KEY.match(key) or any(c in value for c in "\r\n\x00"):
        return None
    if _PLAIN_VALUE.match(value):
        return f"{key}={value}"
    if "'" not in value:
        return f"{key}='{value}'"
    if not any(c in value for c in '$"\\'):
        return f'{key}="{value}"'
    return None


def merge_env(text: str, updates: dict[str, str], header: str) -> str:
    """``text`` with ``updates`` applied: an existing key's last line replaced (earlier duplicates removed),
    new keys appended under ``header``. Comments and other lines are kept as they are."""
    lines = (text or "").splitlines()
    where: dict[str, list[int]] = {}
    for i, line in enumerate(lines):
        m = _ENV_LINE.match(line)
        if m and not line.lstrip().startswith("#"):
            where.setdefault(m.group(1), []).append(i)
    drop: set[int] = set()
    new: list[str] = []
    for key, value in updates.items():
        line = env_line(key, value)
        if line is None:  # callers only pass writable values
            raise ValueError(f"{key} can't be written to a .env")
        if key in where:
            *earlier, last = where[key]
            lines[last] = line
            drop.update(earlier)
        else:
            new.append(line)
    out = [line for i, line in enumerate(lines) if i not in drop]
    if new:
        if out and out[-1].strip():
            out.append("")
        out.append(f"# {header}")
        out.extend(new)
    return "\n".join(out) + "\n"


def env_list_to_map(items: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items or []:
        if isinstance(item, str):
            key, eq, value = item.partition("=")
            if key:
                out[key] = value if eq else ""
    return out


def compose_references(compose: str) -> tuple[set[str], bool]:
    """Variable names a compose file references, and whether any service loads ``.env`` with ``env_file``."""
    names = {a or b for a, b in _VAR_REF.findall(compose.replace("$$", ""))}
    loads_env = False
    try:
        doc = yaml.safe_load(compose)
    except yaml.YAMLError:
        doc = None
    services = doc.get("services") if isinstance(doc, dict) else None
    for svc in (services or {}).values():
        files = svc.get("env_file") if isinstance(svc, dict) else None
        files = [files] if isinstance(files, (str, dict)) else files or []
        for f in files:
            path = f.get("path") if isinstance(f, dict) else f
            if isinstance(path, str) and path.removeprefix("./") == ".env":
                loads_env = True
    return names, loads_env


def public_tokens(*items: Any) -> set[str]:
    """Strings the agent already sees or supplied: its own arguments, variable names, and a container's structure
    (name, image and its parts, networks, IPs, ports, paths, limits; never env, command, entrypoint or labels).

    A copied value equal to one of these isn't news to the agent, so it isn't scrubbed or sealed: otherwise
    ``POSTGRES_USER=postgres`` would black out the image ``postgres:16`` in a preview.
    """
    out: set[str] = set()

    def add(v: Any) -> None:
        if isinstance(v, bool) or v is None:
            return
        if isinstance(v, (int, float)):
            out.add(str(v))
        elif isinstance(v, str):
            out.add(v)
            out.update(p for p in re.split(r"[:@=,\s]+", v) if p)
            out.update(p for p in re.split(r"[/:@=,\s]+", v) if p)
        elif isinstance(v, dict):
            for k, x in v.items():
                if k not in _PRIVATE_FIELDS:
                    add(k)
                    add(x)
        elif isinstance(v, (list, tuple, set, frozenset)):
            for x in v:
                add(x)

    for item in items:
        add(item)
    return out


def sensitive(values: Any, public: set[str]) -> list[str]:
    """The values worth guarding: 4+ characters, not a common word, not already visible (``public_tokens``)."""
    return sorted({v for v in values if isinstance(v, str) and len(v) >= MIN_SEAL_CHARS
                   and v.lower() not in _COMMON_VALUES and v not in public})


# -- the tools ---------------------------------------------------------------------------------------


class EnvTools:
    def __init__(self, runner: CliRunner, editor: ComposeEditor, inline: InlineTools, redactor: Redactor,
                 audit: AuditLog) -> None:
        self.runner = runner
        self.editor = editor
        self.inline = inline
        self.redactor = redactor
        self.audit = audit
        self.settings = runner.settings
        self._clock = time.monotonic  # replaced in tests
        self._sleep = time.sleep

    # -- sealing ------------------------------------------------------------------------------------

    def _sealer(self, values: Any, public: set[str]) -> tuple[Redactor, list[str]]:
        secrets = sensitive(values, public)
        return Redactor(self.settings.secrets() + secrets), secrets

    @staticmethod
    def _seal(obj: dict[str, Any], secrets: list[str]) -> dict[str, Any]:
        """Return ``obj`` unless one of ``secrets`` appears anywhere in it outside the fields this module builds
        from fixed text and names (``_BUILT_FIELDS``)."""
        text = json.dumps({k: v for k, v in obj.items() if k not in _BUILT_FIELDS}, default=str)
        if any(s in text or json.dumps(s)[1:-1] in text for s in secrets):
            raise _Withheld
        return obj

    def _record(self, secrets: list[str], **fields: Any) -> None:
        try:
            self.audit.record(**self._seal(fields, secrets))
        except _Withheld:
            self.audit.record(tool=fields.get("tool"), action=fields.get("action"), outcome="withheld",
                              reason="audit record would have contained a copied value")

    def _result(self, result: dict[str, Any], secrets: list[str]) -> dict[str, Any]:
        try:
            return self._seal(result, secrets)
        except _Withheld:
            return {"ok": False, "withheld": True, "error": WITHHELD}

    def _error(self, stderr: str, scrub: Redactor, fallback: str) -> str:
        return self.redactor.text(scrub.text(clean_error(stderr) or "")) or fallback

    # -- reading -------------------------------------------------------------------------------------

    def _endpoint(self, arg: str, spec: Any) -> tuple[str, str]:
        if not isinstance(spec, dict) or len(spec) != 1 or not ({"project", "container"} & set(spec)):
            raise ValueError(f'{arg} must be {{"project": "<name>"}} or {{"container": "<name>"}}')
        kind, name = next(iter(spec.items()))
        if not isinstance(name, str) or not _NAME.match(name):
            raise ValueError(f"{arg}.{kind} must be a name or id (letters, digits, '.', '_', '-')")
        return kind, name

    def _is_self(self, kind: str, name: str, env: str) -> bool:
        s = self.settings
        if env != (s.self_env or s.default_env):
            return False
        if kind == "project":
            return self.runner._is_self_project(name, env)
        return self.runner._is_self_container(name, env)

    def _container_config(self, name: str, env: str) -> dict[str, Any]:
        try:
            data = self.inline._cli_json(["containers", "edit", name], env)
        except LookupError:
            raise LookupError(f"container {name!r} not found (or Arcane couldn't read its settings)") from None
        if not isinstance(data, dict):
            raise LookupError(f"container {name!r}: unexpected response from Arcane")
        return data

    def _image_env(self, image: str, env: str) -> tuple[dict[str, str], dict[str, Any]]:
        """The image's own env defaults and config (best effort: {} when Arcane can't say)."""
        try:
            data = self.inline._cli_json(["images", "get", image], env)
        except LookupError:
            return {}, {}
        config = data.get("config") if isinstance(data, dict) else None
        config = config if isinstance(config, dict) else {}
        return env_list_to_map(config.get("env")), config

    def _project_env(self, name: str, env: str) -> tuple[str, str]:
        """(project id, raw .env text). Raises LookupError."""
        project_id = self.editor._project_id(name, env)
        text = self.editor._env_content(env, project_id)
        if text is None:
            raise LookupError(f"Arcane didn't return the .env of project {name!r}")
        return project_id, text

    def _read_side(self, kind: str, name: str, env: str, role: str) -> dict[str, Any]:
        """Everything about one end of a copy, values included (server-side only)."""
        if kind == "project":
            project_id, text = self._project_env(name, env)
            values, interpolated = read_env(text)
            return {"kind": kind, "name": name, "env": env, "project_id": project_id, "text": text,
                    "values": values, "interpolated": interpolated, "image_defaults": {}}
        config = self._container_config(name, env)
        values = env_list_to_map(config.get("environment"))
        side = {"kind": kind, "name": name, "env": env, "config": config, "values": values,
                "interpolated": set(), "image_defaults": {}}
        if role == "target":
            if config.get("isCompose") or config.get("composeProject"):
                raise ValueError(f"container {name!r} belongs to the compose project "
                                 f"{config.get('composeProject')!r}: copy into the project instead "
                                 f'(target {{"project": "{config.get("composeProject")}"}}), then redeploy it')
            if config.get("editDisabled"):
                raise ValueError(f"Arcane doesn't allow editing container {name!r}")
        else:
            side["image_defaults"] = self._image_env(str(config.get("image") or ""), env)[0]
        return side

    # -- arcane_env_copy ---------------------------------------------------------------------------

    def copy(self, source: dict[str, str], target: dict[str, str], keys: list[str] | None = None,
             all_keys: bool = False, exclude: list[str] | None = None, overwrite: bool | list[str] = False,
             env_id: str | None = None, target_env_id: str | None = None,
             confirm: bool = False) -> dict[str, Any]:
        started = time.monotonic()
        audit: dict[str, Any] = {"tool": "arcane_env_copy", "action": "copy", "source": source, "target": target,
                                 "env_id": env_id, "confirm": confirm}
        secrets: list[str] = []
        if effective_readonly(self.settings):
            self._record(secrets, **audit, outcome="blocked", reason="read-only mode")
            return {"ok": False, "blocked": True, "error": "Copying env values is not permitted: the server is in "
                                                           "read-only mode."}
        try:
            src_kind, src_name = self._endpoint("source", source)
            dst_kind, dst_name = self._endpoint("target", target)
            if bool(keys) == bool(all_keys):
                raise ValueError("give `keys` (a list of variable names) or all_keys=true, not both")
            for arg, items in (("keys", keys), ("exclude", exclude)):
                if items is not None and not isinstance(items, list):
                    raise ValueError(f"{arg} must be a list of variable names")
            names = list(keys or [])
            skip = list(exclude or [])
            over = overwrite if isinstance(overwrite, list) else []
            for arg, items in (("keys", names), ("exclude", skip), ("overwrite", over)):
                if not all(isinstance(k, str) and _ENV_KEY.match(k) for k in items) or len(items) > MAX_KEYS:
                    raise ValueError(f"{arg} must be a list of at most {MAX_KEYS} variable names")
            if not isinstance(overwrite, (bool, list)):
                raise ValueError("overwrite must be true, false or a list of variable names")
            src_env = self.runner.resolve_env(env_id)
            dst_env = self.runner.resolve_env(target_env_id) if target_env_id not in (None, "") else src_env
            audit.update(env_id=src_env, target_env_id=dst_env)
            if (src_kind, src_name, src_env) == (dst_kind, dst_name, dst_env):
                raise ValueError("source and target are the same")
            for role, kind, name, env in (("source", src_kind, src_name, src_env),
                                          ("target", dst_kind, dst_name, dst_env)):
                if self._is_self(kind, name, env):
                    raise ValueError(f"the {role} is this MCP server's own {kind}: its environment holds the "
                                     "server's credentials, so it can't be copied from or into through MCP. "
                                     "Use the Arcane UI.")
            src = self._read_side(src_kind, src_name, src_env, "source")
            dst = self._read_side(dst_kind, dst_name, dst_env, "target")
        except (ValueError, LookupError) as exc:
            self._record(secrets, **audit, outcome="rejected", reason=str(exc))
            return {"ok": False, "error": str(exc)}

        public = public_tokens(src_name, dst_name, names, skip, over, list(src["values"]), list(dst["values"]),
                               src.get("config"), dst.get("config"), list(src["image_defaults"].values()))
        scrub, secrets = self._sealer([*src["values"].values(), *dst["values"].values()], public)
        own = set(self.settings.secrets())
        plan = self._plan(src, dst, names, all_keys, set(skip), overwrite, own)
        writes = {k: src["values"][k] for k in plan["added"] + plan["overwritten"]}
        audit.update(keys=sorted(writes), sha256=hashlib.sha256(
            json.dumps(sorted(writes.items())).encode()).hexdigest()[:16] if writes else None)
        result: dict[str, Any] = {
            "source": f"{src_kind} {src_name}", "target": f"{dst_kind} {dst_name}", "env_id": src_env,
            **({"target_env_id": dst_env} if dst_env != src_env else {}),
            **{k: v for k, v in plan.items() if v},
        }
        if dst_kind == "project" and writes:
            result.update(self._references(dst_name, dst_env, list(writes)))
        if not writes:
            self._record(secrets, **audit, outcome="unchanged")
            return self._result({"ok": True, "unchanged": True, **result,
                                 "message": "Nothing to write: see skipped/unchanged/missing."}, secrets)
        effect = ("The project's .env is updated; running containers keep the old values until the project is "
                  "redeployed." if dst_kind == "project" else
                  "The container is RECREATED with the new environment (new ID, restart; data not in a volume is "
                  "lost).")
        if not confirm:
            self._record(secrets, **audit, outcome="needs_confirmation")
            return self._result({"ok": False, "needs_confirmation": True, **result,
                                 "message": "Nothing was changed. Show the user which variables would be added "
                                            "or overwritten (names only; values are never shown) and ask them to "
                                            "approve, then call arcane_env_copy again with the same arguments and "
                                            f"confirm=true. {effect}"}, secrets)

        if dst_kind == "project":
            content = merge_env(dst["text"], writes, f"Copied from {src_kind} {src_name} by arcane-cli-mcp")
            code, _, stderr, timed_out = self._with_files(
                "envcopy-", {".env": content}, ["projects", "update", dst["project_id"], "--env-file", "{.env}"], dst_env)
        else:
            current = list(dst["config"].get("environment") or [])
            kept = [e for e in current if str(e).partition("=")[0] not in writes]
            payload = {"environment": kept + [f"{k}={v}" for k, v in writes.items()]}
            code, _, stderr, timed_out = self._with_files(
                "envcopy-", {"edit.json": json.dumps(payload)},
                ["containers", "edit", dst_name, "--file", "{edit.json}"], dst_env,
                self.runner.timeout_for(("containers", "update")))
        ok = code == 0 and not timed_out
        self._record(secrets, **audit, outcome="ok" if ok else "error", exit_code=code,
                     duration_ms=int((time.monotonic() - started) * 1000))
        if not ok:
            return self._result({"ok": False, "exit_code": code, **result, "error": self._error(
                stderr, scrub, "Timed out; check the target in the Arcane UI." if timed_out
                else f"arcane-cli exited with code {code}")}, secrets)
        result["verified"], mismatched = self._verify(dst, writes)
        if mismatched:
            result["not_verified"] = mismatched
        msg = (f"Copied {len(writes)} variable(s) into project {dst_name}'s .env. Redeploy the project for running "
               f"containers to see them: ask the user, then arcane_run ['projects', 'redeploy', '{dst_name}']."
               if dst_kind == "project" else
               f"Copied {len(writes)} variable(s) into container {dst_name}; it was recreated with them.")
        if result.get("unreferenced"):
            msg += (" The compose file doesn't use " + ", ".join(result["unreferenced"]) + ": add `KEY: ${KEY}` "
                    "under the service's environment with arcane_project_compose so the container gets them.")
        return self._result({"ok": True, **result, "message": msg}, secrets)

    def _plan(self, src: dict[str, Any], dst: dict[str, Any], names: list[str], all_keys: bool, skip: set[str],
              overwrite: bool | list[str], own: set[str]) -> dict[str, Any]:
        sv, tv = src["values"], dst["values"]
        if all_keys:
            defaults = src["image_defaults"]
            image_default = sorted(k for k in sv if k in defaults and defaults[k] == sv[k] and k not in _RUNTIME_KEYS)
            selected = [k for k in sv if k not in _RUNTIME_KEYS and k not in image_default]
        else:
            image_default, selected = [], names
        plan: dict[str, list[Any]] = {"added": [], "overwritten": [], "unchanged": [], "missing": [],
                                      "skipped": [], "image_defaults_left_out": image_default}
        status: list[dict[str, str]] = []
        for key in dict.fromkeys(selected):
            if key in skip:
                continue
            if key not in sv:
                plan["missing"].append(key)
                continue
            value = sv[key]
            row = {"key": key, "value": "set" if value else "empty"}
            reason = None
            if value in own:
                reason = "its value is one of this MCP server's own credentials"
            elif key in src["interpolated"]:
                reason = "its value in the source .env uses ${...}; copy it in the Arcane UI"
            elif dst["kind"] == "project" and env_line(key, value) is None:
                reason = ("the name isn't a valid .env variable" if not _VAR_KEY.match(key)
                          else "the value has a newline or mixes quotes, $ and \\ in a way a .env can't hold")
            elif key in tv and tv[key] == value:
                plan["unchanged"].append(key)
                continue
            elif key in tv and not (overwrite is True or (isinstance(overwrite, list) and key in overwrite)):
                reason = "the target already has it (pass overwrite to replace it)"
            if reason:
                plan["skipped"].append({"key": key, "reason": reason})
                continue
            row["target_had"] = ("set" if tv[key] else "empty") if key in tv else "missing"
            plan["overwritten" if key in tv else "added"].append(key)
            status.append(row)
        plan["values"] = status
        return plan

    def _references(self, project: str, env: str, keys: list[str]) -> dict[str, Any]:
        try:
            compose = self.editor._current(project, env)["compose"]
        except LookupError:
            return {}
        names, loads_env = compose_references(compose)
        if loads_env:
            return {}
        missing = [k for k in keys if k not in names]
        return {"unreferenced": missing} if missing else {}

    def _verify(self, dst: dict[str, Any], writes: dict[str, str]) -> tuple[bool, list[str]]:
        """Read the target back (server-side) and compare; only names leave."""
        try:
            if dst["kind"] == "project":
                _, text = self._project_env(dst["name"], dst["env"])
                values = read_env(text)[0]
            else:
                values = env_list_to_map(self._container_config(dst["name"], dst["env"]).get("environment"))
        except (LookupError, ValueError):
            return False, []
        mismatched = sorted(k for k, v in writes.items() if values.get(k) != v)
        return not mismatched, mismatched

    def _with_files(self, prefix: str, files: dict[str, str], args: list[str], env: str,
                    timeout: int | None = None) -> tuple[int | None, str, str, bool]:
        """Write ``files`` to a private temp dir and run ``args`` with ``{name}`` replaced by each file's path."""
        tmpdir = Path(tempfile.mkdtemp(prefix=prefix, dir=self.settings.state_dir))
        try:
            os.chmod(tmpdir, 0o700)
            paths = {}
            for name, content in files.items():
                path = tmpdir / name
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(content)
                paths["{" + name + "}"] = str(path)
            argv = [paths.get(a, a) for a in args] + ["--yes"]
            return self.inline._cli(argv, env, timeout)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    # -- arcane_container_convert -------------------------------------------------------------------

    def convert(self, container: str, project: str, service: str | None = None, env_id: str | None = None,
                confirm: bool = False) -> dict[str, Any]:
        started = time.monotonic()
        audit: dict[str, Any] = {"tool": "arcane_container_convert", "action": "convert", "container": container,
                                 "project": project, "env_id": env_id, "confirm": confirm}
        secrets: list[str] = []
        if effective_readonly(self.settings):
            self._record(secrets, **audit, outcome="blocked", reason="read-only mode")
            return {"ok": False, "blocked": True, "error": "Converting containers is not permitted: the server is "
                                                           "in read-only mode."}
        try:
            if not isinstance(container, str) or not _NAME.match(container):
                raise ValueError("container must be a container name or id")
            if not isinstance(project, str) or not _PROJECT.match(project):
                raise ValueError("project must be a new project name: lowercase letters, digits, '-' and '_'")
            service = service or project
            if not _SERVICE.match(service):
                raise ValueError("service must be lowercase letters, digits, '.', '-' and '_'")
            env = self.runner.resolve_env(env_id)
            audit["env_id"] = env
            if self._is_self("container", container, env) or self._is_self("project", project, env):
                raise ValueError("that is this MCP server's own deployment: change it in the Arcane UI")
            config = self._container_config(container, env)
            if config.get("isCompose") or config.get("composeProject"):
                raise ValueError(f"{container!r} already belongs to the compose project "
                                 f"{config.get('composeProject')!r}")
            try:
                self.editor._project_id(project, env)
            except LookupError:
                pass
            else:
                raise ValueError(f"project {project!r} already exists: pick a new name")
            details = self._container_details(container, env)
            image_env, image_config = self._image_env(str(config.get("image") or ""), env)
        except (ValueError, LookupError) as exc:
            self._record(secrets, **audit, outcome="rejected", reason=str(exc))
            return {"ok": False, "error": str(exc)}

        values = env_list_to_map(config.get("environment"))
        doc, env_values, env_rows, skipped, notes = build_compose(
            config, details, image_env, image_config, service, set(self.settings.secrets()))
        scrub, secrets = self._sealer([*values.values(), *env_values.values()], public_tokens(
            container, project, service, list(values), list(env_values), config, details, list(image_env.values())))
        compose = yaml.safe_dump(doc, sort_keys=False, default_flow_style=False, width=1000)
        risks = hostsafety.compose_risks(doc, env_values)
        if risks:
            self._record(secrets, **audit, outcome="blocked", reason="host-level settings: " + "; ".join(risks))
            return self._result({"ok": False, "blocked": True, "risks": risks, "error": (
                "This container has settings that give it control of the Docker host, so it can't be converted "
                "through MCP. The user can create the project in the Arcane web UI instead.")}, secrets)
        env_text = "".join(f"{env_line(k, v)}\n" for k, v in env_values.items())
        unraid = (config.get("labels") or {}).get(UNRAID_MANAGED) == "dockerman"
        preview: dict[str, Any] = {
            "container": container, "project": project, "service": service, "env_id": env,
            # The compose file holds ${KEY} references only; scrub() covers values that also sit in a command
            # or label.
            "compose": self.redactor.text(scrub.text(compose)),
            "env": env_rows, **({"env_skipped": skipped} if skipped else {}),
            "notes": notes, "unraid_managed": unraid,
        }
        audit.update(keys=sorted(env_values), sha256=hashlib.sha256(compose.encode()).hexdigest()[:16])
        if not confirm:
            self._record(secrets, **audit, outcome="needs_confirmation")
            msg = ("Nothing was created. Show the user the compose file, the env variable names and the notes, and "
                   "ask them to approve. Then call arcane_container_convert again with the same arguments and "
                   "confirm=true. That creates the project with the values in its .env but does NOT deploy it, "
                   f"and {container} keeps running. Switching over is a separate step (arcane_container_cutover).")
            return self._result({"ok": False, "needs_confirmation": True, **preview, "message": msg}, secrets)

        code, stdout, stderr, timed_out = self._with_files(
            "convert-", {"compose.yaml": compose, ".env": env_text},
            ["projects", "create", "--name", project, "-f", "{compose.yaml}", "--env-file", "{.env}"], env)
        ok = code == 0 and not timed_out
        self._record(secrets, **audit, outcome="ok" if ok else "error", exit_code=code,
                     duration_ms=int((time.monotonic() - started) * 1000))
        if not ok:
            return self._result({"ok": False, "exit_code": code, **preview, "error": self._error(
                stderr, scrub, f"arcane-cli exited with code {code}")}, secrets)
        verified = None
        try:
            _, text = self._project_env(project, env)
            back = read_env(text)[0]
            verified = all(back.get(k) == v for k, v in env_values.items())
        except LookupError:
            pass
        project_id = None
        try:
            project_id = self.editor._project_id(project, env)
        except LookupError:
            pass
        ref = project_id or project
        result = {"ok": True, **preview, "project_id": project_id, "verified": verified, "message": (
            f"Project {project} created but NOT deployed; {container} is unchanged and still running. Next: "
            "have the user review the notes (anything Arcane couldn't see, like devices or extra parameters, "
            f"goes into the compose file with arcane_project_compose), then arcane_container_cutover "
            f"(container={container!r}, project={ref!r}) to switch over. Use project={ref!r} in later calls.")}
        return self._result(result, secrets)

    def _container_details(self, name: str, env: str) -> dict[str, Any]:
        try:
            data = self.inline._cli_json(["containers", "get", name], env)
        except LookupError:
            return {}
        return data if isinstance(data, dict) else {}

    # -- arcane_container_cutover -------------------------------------------------------------------

    def cutover(self, container: str, project: str, env_id: str | None = None, rollback: bool = False,
                confirm: bool = False, health_timeout: int | None = None) -> dict[str, Any]:
        started = time.monotonic()
        audit: dict[str, Any] = {"tool": "arcane_container_cutover", "action": "rollback" if rollback else "cutover",
                                 "container": container, "project": project, "env_id": env_id, "confirm": confirm}
        secrets: list[str] = []
        if effective_readonly(self.settings):
            self._record(secrets, **audit, outcome="blocked", reason="read-only mode")
            return {"ok": False, "blocked": True, "error": "Cutover is not permitted: the server is in read-only "
                                                           "mode."}
        try:
            if not isinstance(container, str) or not _NAME.match(container):
                raise ValueError("container must be a container name or id")
            if not isinstance(project, str) or not _NAME.match(project):
                raise ValueError("project must be a project name")
            wait = HEALTH_TIMEOUT_S if health_timeout is None else health_timeout
            if not isinstance(wait, int) or isinstance(wait, bool) or not 0 <= wait <= MAX_HEALTH_TIMEOUT_S:
                raise ValueError(f"health_timeout must be a number of seconds from 0 to {MAX_HEALTH_TIMEOUT_S}")
            env = self.runner.resolve_env(env_id)
            audit["env_id"] = env
            if self._is_self("container", container, env) or self._is_self("project", project, env):
                raise ValueError("that is this MCP server's own deployment: change it in the Arcane UI")
            config = self._container_config(container, env)
            if config.get("isCompose") or config.get("composeProject"):
                raise ValueError(f"{container!r} belongs to a compose project; cutover is for a standalone container")
            # Exact name or ID only; every command below gets the ID, which arcane-cli can't mistake for another
            # project whose name merely contains this one.
            project_id, env_text = self._project_env(project, env)
            state = self._project_state(project_id, env)
        except (ValueError, LookupError) as exc:
            self._record(secrets, **audit, outcome="rejected", reason=str(exc))
            return {"ok": False, "error": str(exc)}

        project_values = read_env(env_text)[0]
        container_values = env_list_to_map(config.get("environment"))
        scrub, secrets = self._sealer([*project_values.values(), *container_values.values()], public_tokens(
            container, project, list(project_values), list(container_values), config))
        running = bool(config.get("running"))
        restart = str((config.get("hostConfig") or {}).get("restartPolicy", {}).get("name") or "no")
        unraid = (config.get("labels") or {}).get(UNRAID_MANAGED) == "dockerman"
        info: dict[str, Any] = {"container": container, "container_running": running, "project": project,
                                "project_id": project_id, "project_status": state.get("status"), "env_id": env,
                                "unraid_managed": unraid}
        warnings = cutover_warnings(unraid, restart)
        if warnings:
            info["warnings"] = warnings
        if rollback:
            steps = [f"projects down {project}", f"containers start {container}"]
        else:
            check = (f"wait up to {wait}s for its healthchecks to pass (containers without one must keep running "
                     f"for {SETTLE_S}s)" if wait else "check that it is running (health_timeout=0: no health wait)")
            steps = ([f"containers stop {container}"] if running else []) + [
                f"projects up {project}", f"{check}; if not: projects down {project}"
                + (f" and containers start {container}" if running else "")]
        info["steps"] = steps
        if not confirm:
            self._record(secrets, **audit, outcome="needs_confirmation")
            what = "roll back to the old container" if rollback else "switch over"
            return self._result({"ok": False, "needs_confirmation": True, **info, "message": (
                f"Nothing was changed. Show the user the steps and warnings and ask them to approve this {what}, "
                "then call arcane_container_cutover again with the same arguments and confirm=true. The old "
                "container is stopped, never removed.")}, secrets)

        done: list[str] = []

        def run(args: list[str], long: bool = False) -> tuple[bool, str]:
            code, _, stderr, timed_out = self.inline._cli(
                args, env, self.runner.timeout_for(tuple(args[:2])) if long else None)
            ok = code == 0 and not timed_out
            if ok:
                done.append(" ".join(args))
            return ok, "" if ok else self._error(stderr, scrub, f"`{' '.join(args)}` failed (exit code {code})")

        if rollback:
            ok, err = run(["projects", "down", project_id])
            if ok:
                ok, err = run(["containers", "start", container])
            self._record(secrets, **audit, outcome="ok" if ok else "error", steps=done,
                         duration_ms=int((time.monotonic() - started) * 1000))
            out = {"ok": ok, **info, "done": [d.replace(project_id, project) for d in done]}
            out.update({"message": f"Rolled back: {project} is down and {container} is started."} if ok
                       else {"error": err})
            return self._result(out, secrets)

        err = ""
        ok = True
        if running:
            ok, err = run(["containers", "stop", container])
        if ok:
            ok, err = run(["projects", "up", project_id], long=True)
        health: dict[str, Any] | None = None
        if ok:
            state = self._project_state(project_id, env)
            total, up = state.get("serviceCount"), state.get("runningCount")
            ok = str(state.get("status") or "").lower() == "running" and (total is None or up == total)
            if not ok:
                err = (f"{project} didn't come up fully (status {state.get('status')!r}, "
                       f"{up}/{total} running): check arcane_check what=project for its logs")
        if ok and wait:
            health = self._wait_healthy(project, project_id, env, wait)
            ok = health["state"] in ("healthy", "running")
            if not ok:
                err = f"{project} came up but {health['problem']}: check arcane_check what=project for its logs"
        rolled_back = False
        if not ok and any(s.startswith("containers stop") for s in done):
            run(["projects", "down", project_id])
            rolled_back, _ = run(["containers", "start", container])
        self._record(secrets, **audit, outcome="ok" if ok else "error", steps=done, rolled_back=rolled_back,
                     health=health and health["state"],
                     duration_ms=int((time.monotonic() - started) * 1000))
        out = {"ok": ok, **info, "done": [d.replace(project_id, project) for d in done]}
        if health is not None:
            out["health"] = health["state"]
            out["health_wait_seconds"] = health["waited"]
            if health.get("containers"):
                out["health_containers"] = health["containers"]
        if ok:
            out["project_status"] = state.get("status")
            out["message"] = (f"Switched over: {container} is stopped (not removed) and {project} is running. "
                              "Tell the user what's left in the warnings; arcane_container_cutover with "
                              "rollback=true goes back.")
        else:
            out["rolled_back"] = rolled_back
            out["error"] = err + (f". {container} was started again." if rolled_back else "")
        return self._result(out, secrets)

    def _wait_healthy(self, project: str, project_id: str, env: str, timeout: int) -> dict[str, Any]:
        """Watch the project's containers after ``projects up`` until they are healthy, or something is wrong.

        A container with a healthcheck must report healthy; one without must keep running (same start time, not
        exited or restarting) for SETTLE_S. Anything unhealthy, exited or restarted, or still starting after
        ``timeout`` seconds, ends the wait. Returns {state, waited, problem?, containers?}; state is "healthy"
        (every container has a healthcheck that passed), "running" (all fine, some have no healthcheck),
        "unhealthy", "exited", "restarted" or "timeout".
        """
        started = self._clock()
        seen: dict[str, str] = {}
        while True:
            elapsed = self._clock() - started
            rows, problem, pending = [], None, False
            members = self._project_members(project, project_id, env)
            if not members:
                pending = True
            for ref in members:
                st = self._container_state(ref, env)
                status = str(st.get("status") or "").lower()
                health = str((st.get("health") or {}).get("status") or "").lower() if isinstance(
                    st.get("health"), dict) else ""
                when = str(st.get("startedAt") or "")
                row = {"container": ref, "status": status or "unknown", **({"health": health} if health else {})}
                rows.append(row)
                if status == "restarting" or (ref in seen and when and seen[ref] != when):
                    problem = problem or ("restarted", f"{ref} restarted")
                elif status in ("exited", "dead"):
                    code = st.get("exitCode")
                    problem = problem or ("exited", f"{ref} stopped ({status}"
                                          + (f", exit code {code}" if code not in (None, "") else "") + ")")
                elif health == "unhealthy":
                    problem = problem or ("unhealthy", f"{ref} is unhealthy")
                elif health == "starting" or status != "running":
                    pending = True
                if when:
                    seen.setdefault(ref, when)
            waited = int(round(elapsed))
            if problem:
                return {"state": problem[0], "waited": waited, "problem": problem[1], "containers": rows}
            no_check = [r for r in rows if "health" not in r]
            if not pending and (not no_check or elapsed >= SETTLE_S):
                return {"state": "running" if no_check else "healthy", "waited": waited, "containers": rows}
            if elapsed >= timeout:
                still = [r["container"] for r in rows if r.get("health") == "starting"] or [project]
                return {"state": "timeout", "waited": waited, "containers": rows,
                        "problem": f"{', '.join(still)} was still starting after {timeout}s"}
            self._sleep(HEALTH_POLL_S)

    def _project_members(self, project: str, project_id: str, env: str) -> list[str]:
        """Names (or IDs) of the project's containers: from the project's runtime services, else by label."""
        try:
            data = self.inline._cli_json(["projects", "get", project_id], env)
        except LookupError:
            data = {}
        services = data.get("runtimeServices") if isinstance(data, dict) else None
        refs = [str(s.get("containerName") or s.get("containerId") or "") for s in services or []
                if isinstance(s, dict)]
        if refs and all(refs):
            return refs
        name = str((data or {}).get("name") or project) if isinstance(data, dict) else project
        try:
            listed = self.inline._cli_json(["containers", "list", "--all"], env)
        except LookupError:
            return []
        items = listed if isinstance(listed, list) else []
        return [str((c.get("names") or [c.get("id")])[0]).lstrip("/") for c in items if isinstance(c, dict)
                and str((c.get("labels") or {}).get("com.docker.compose.project") or "").lower() == name.lower()]

    def _container_state(self, ref: str, env: str) -> dict[str, Any]:
        try:
            data = self.inline._cli_json(["containers", "get", ref], env)
        except LookupError:
            return {}
        state = data.get("state") if isinstance(data, dict) else None
        return state if isinstance(state, dict) else {}

    def _project_state(self, project: str, env: str) -> dict[str, Any]:
        try:
            data = self.inline._cli_json(["projects", "get", project], env)
        except LookupError:
            return {}
        if not isinstance(data, dict):
            return {}
        return {k: data.get(k) for k in ("status", "serviceCount", "runningCount")}


def cutover_warnings(unraid: bool, restart: str) -> list[str]:
    out = []
    if unraid:
        out += [
            "Unraid manages the old container: turn its AUTOSTART off on Unraid's Docker tab, or Unraid starts it "
            "again at the next array or Docker start and it fights the project for its ports or IP.",
            "Don't press Update or Apply on the old container in Unraid, and turn it off in any auto-update plugin "
            "(CA Auto Update): either recreates and starts it.",
            "Once the project has run well for a while, the old container can be removed in Unraid (Remove, "
            "keeping the image is fine); its appdata folders stay where they are because the project mounts them.",
        ]
    if restart in ("always", "unless-stopped") and unraid:
        out.append(f"The old container's restart policy is {restart!r}: a Docker restart may start it again. "
                   "Removing it in Unraid after the cutover avoids that.")
    elif restart == "always":
        out.append("The old container's restart policy is 'always': Docker starts it again when the daemon "
                   "restarts, even though it was stopped. Remove it once the project has proven itself.")
    return out


# -- secrets on a container's command line (#39) --------------------------------------------------------------

# An opaque token on its own: long, one "word", letters and digits mixed (cloudflared's base64 tunnel token,
# API keys). Paths, URLs and dotted names don't match.
_OPAQUE = re.compile(r"^(?=.*[0-9])(?=.*[A-Za-z])[A-Za-z0-9+/=_-]{32,}$")
_SHAPE_CHECK = Redactor([])


def _looks_secret_value(value: str) -> bool:
    if not value or value.startswith(("/", "-", "$")):
        return False
    return bool(_OPAQUE.match(value)) or _SHAPE_CHECK.text(value) != value


def _flag_var(flag: str) -> str:
    name = re.sub(r"[^A-Za-z0-9_]", "_", flag.lstrip("-")).upper().strip("_")
    return name if _VAR_KEY.match(name or "-") else "CMD_SECRET"


def command_secrets(command: list[str], taken: dict[str, str]) -> tuple[list[tuple[int, str, str, str]], list[str]]:
    """Credential-looking arguments of ``command``: [(index, prefix, VAR, value)] and the VAR names.

    Caught: ``--token X`` / ``--token=X`` (any flag whose name looks like a credential), ``KEY=value`` whose
    key does, and values that look like a token by shape. The argument becomes ``prefix + ${VAR}`` in the compose
    file and the value goes to the .env, so it never sits in the compose file or a preview. ``taken`` is the
    .env so far (a VAR already holding the same value is reused; a different value gets a suffix).
    """
    found: list[tuple[int, str, str, str]] = []
    used = dict(taken)

    def var_for(base: str, value: str) -> str:
        name, n = base, 2
        while name in used and used[name] != value:
            name, n = f"{base}_{n}", n + 1
        used[name] = value
        return name

    i = 0
    while i < len(command):
        arg = command[i]
        if not isinstance(arg, str):
            i += 1
            continue
        if arg.startswith("-") and len(arg) > 1:
            flag, eq, value = arg.partition("=")
            secret_flag = is_secret_name(flag.lstrip("-").replace("-", "_"))
            if eq and value and (secret_flag or _looks_secret_value(value)):
                found.append((i, flag + "=", var_for(_flag_var(flag), value), value))
            elif not eq and secret_flag and i + 1 < len(command) and isinstance(command[i + 1], str) \
                    and command[i + 1] and not command[i + 1].startswith("-"):
                found.append((i + 1, "", var_for(_flag_var(flag), command[i + 1]), command[i + 1]))
                i += 1
            i += 1
            continue
        key, eq, value = arg.partition("=")
        if eq and value and _VAR_KEY.match(key) and (is_secret_name(key) or _looks_secret_value(value)):
            found.append((i, key + "=", var_for(key.upper(), value), value))
        elif _looks_secret_value(arg):
            found.append((i, "", var_for("CMD_SECRET", arg), arg))
        i += 1
    return found, [f[2] for f in found]


# -- compose from a container -------------------------------------------------------------------------


def _escape_dollars(value: Any) -> Any:
    if isinstance(value, str):
        return value.replace("$", "$$")
    if isinstance(value, list):
        return [_escape_dollars(v) for v in value]
    if isinstance(value, dict):
        return {k: _escape_dollars(v) for k, v in value.items()}
    return value


def build_compose(config: dict[str, Any], details: dict[str, Any], image_env: dict[str, str],
                  image_config: dict[str, Any], service: str, own_secrets: set[str]
                  ) -> tuple[dict[str, Any], dict[str, str], list[dict[str, str]], list[dict[str, str]], list[str]]:
    """A compose document for a standalone container's edit config (``containers edit`` JSON).

    Returns (compose doc, env values for the .env, env rows {key, value: set|empty}, skipped env rows
    {key, reason}, notes). The doc references every variable as ``${KEY}``; values only go to the .env.
    """
    host = config.get("hostConfig") or {}
    name = str(config.get("name") or service)
    svc: dict[str, Any] = {"image": config.get("image")}
    notes: list[str] = []

    if config.get("hostname") and config["hostname"] != name:
        svc["hostname"] = config["hostname"]
    if config.get("user"):
        svc["user"] = config["user"]
    if config.get("workingDir") and config["workingDir"] != image_config.get("workingDir"):
        svc["working_dir"] = config["workingDir"]
    command = config.get("command") or []
    cmd_secrets: list[tuple[int, str, str, str]] = []
    if command and command != (image_config.get("cmd") or []):
        svc["command"] = list(command)
        cmd_secrets, _ = command_secrets(svc["command"], env_list_to_map(config.get("environment")))
        for idx, _prefix, _var, _value in cmd_secrets:
            svc["command"][idx] = REDACTED  # replaced by the ${VAR} reference after `$` escaping below
    if config.get("entrypoint"):
        notes.append("Entrypoint left to the image's default (Arcane can't tell whether it was overridden). If the "
                     f"container overrode it, add `entrypoint:` ({len(config['entrypoint'])} part(s) today).")

    # Environment: every variable as ${KEY}; values only in the .env.
    env_values: dict[str, str] = {}
    rows: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    environment: dict[str, str] = {}
    unraid = (config.get("labels") or {}).get(UNRAID_MANAGED) == "dockerman"
    unraid_keys: list[str] = []
    for key, value in env_list_to_map(config.get("environment")).items():
        if key in _RUNTIME_KEYS or (key in image_env and image_env[key] == value):
            continue
        if unraid and (key in _UNRAID_KEYS or _UNRAID_PORT_KEY.match(key)):
            unraid_keys.append(key)
            continue
        reason = None
        if value in own_secrets:
            reason = "its value is one of this MCP server's own credentials"
        elif env_line(key, value) is None:
            reason = ("the name can't be a compose variable" if not _VAR_KEY.match(key)
                      else "the value has a newline or mixes quotes, $ and \\ in a way a .env can't hold")
        if reason:
            skipped.append({"key": key, "reason": reason + "; set it by hand in the Arcane UI"})
            continue
        environment[key] = "${" + key + "}"
        env_values[key] = value
        rows.append({"key": key, "value": "set" if value else "empty"})
    moved: list[str] = []
    for _idx, _prefix, var, value in cmd_secrets:
        if var in env_values:
            continue  # the same value is already in the .env under that name
        if env_line(var, value) is None:
            skipped.append({"key": var, "reason": "a command-line credential the .env can't hold (newline or mixed "
                                                  "quotes, $ and \\); set it by hand in the Arcane UI"})
            continue
        env_values[var] = value
        rows.append({"key": var, "value": "set"})
        moved.append(var)
    if moved:
        notes.append(f"Moved {len(moved)} credential-looking command-line argument(s) into the .env: the compose "
                     "file's command references them as " + ", ".join("${" + v + "}" for v in moved)
                     + ". Rotate the credential if it was ever shown in plain text.")
    if environment:
        svc["environment"] = environment
    left_out = [k for k, v in env_list_to_map(config.get("environment")).items()
                if k in image_env and image_env[k] == v and k not in _RUNTIME_KEYS]
    if left_out:
        notes.append(f"Left out {len(left_out)} variable(s) that only repeat the image's defaults: "
                     + ", ".join(left_out) + ".")
    if unraid_keys:
        notes.append(f"Left out {len(unraid_keys)} variable(s) Unraid adds to every container it manages: "
                     + ", ".join(unraid_keys) + ". If the app really reads one, add it back with "
                     "arcane_project_compose.")

    # Ports.
    ports = []
    for port, bindings in sorted((host.get("portBindings") or {}).items()):
        container_port = port[:-4] if port.endswith("/tcp") else port
        for b in bindings or [{}]:
            hp, hip = str(b.get("hostPort") or ""), str(b.get("hostIp") or "")
            if not hp:
                ports.append(container_port)
                continue
            prefix = f"{hip}:" if hip and hip not in ("0.0.0.0", "::") else ""
            if hip.count(":") > 1 and prefix:  # IPv6 host address
                prefix = f"[{hip}]:"
            ports.append(f"{prefix}{hp}:{container_port}")
    if ports:
        svc["ports"] = list(dict.fromkeys(ports))

    # Volumes: binds as they are, named volumes kept by name (external), anonymous volumes reused by name.
    volumes: list[Any] = []
    external_volumes: list[str] = []
    targets: set[str] = set()
    for bind in host.get("binds") or []:
        if not isinstance(bind, str) or ":" not in bind:
            continue
        src, _, rest = bind.partition(":")
        targets.add(rest.split(":", 1)[0])
        volumes.append(bind)
        if not src.startswith("/"):
            external_volumes.append(src)
    for m in host.get("mounts") or []:
        if not isinstance(m, dict) or not m.get("target"):
            continue
        targets.add(m["target"])
        entry: dict[str, Any] = {"type": m.get("type") or "bind", "target": m["target"]}
        if m.get("source") and entry["type"] != "tmpfs":
            entry["source"] = m["source"]
        if m.get("readOnly"):
            entry["read_only"] = True
        if entry["type"] == "volume" and m.get("source"):
            external_volumes.append(m["source"])
        volumes.append(entry)
    for m in details.get("mounts") or []:
        if not isinstance(m, dict) or m.get("type") != "volume" or m.get("destination") in targets:
            continue
        vol = str(m.get("name") or "")
        if not vol:
            continue
        volumes.append(f"{vol}:{m['destination']}" + ("" if m.get("rw", True) else ":ro"))
        external_volumes.append(vol)
        what = "anonymous volume" if _HEX_VOLUME.match(vol) else "volume"
        notes.append(f"The {what} at {m['destination']} is reused by name, so its data carries over.")
    if volumes:
        svc["volumes"] = volumes

    # Networks.
    mode = str(host.get("networkMode") or "")
    networks = config.get("networks") or {}
    top_networks: dict[str, Any] = {}
    if mode in ("host", "none") or mode.startswith("container:"):
        svc["network_mode"] = mode
    elif mode in ("", "default", "bridge") and set(networks) <= {"bridge"}:
        svc["network_mode"] = "bridge"
        notes.append("Kept on Docker's default bridge network (network_mode: bridge), as before.")
    else:
        svc_networks: dict[str, Any] = {}
        live = (details.get("networkSettings") or {}).get("networks") or {}
        macs: list[str] = []
        for net, ep in networks.items():
            if net == "bridge":
                notes.append("The container was also on the default bridge network; compose can't mix that with "
                             "named networks, so it was left out.")
                continue
            ep = ep if isinstance(ep, dict) else {}
            entry = {}
            if ep.get("ipv4Address"):
                entry["ipv4_address"] = ep["ipv4Address"]
            if ep.get("ipv6Address"):
                entry["ipv6_address"] = ep["ipv6Address"]
            mac = str(((live.get(net) or {}) if isinstance(live.get(net), dict) else {}).get("macAddress") or "")
            if entry and _MAC.match(mac):
                # Only with a static IP (macvlan/ipvlan style): DHCP reservations and firewall rules key on it.
                entry["mac_address"] = mac.lower()
                macs.append(net)
            aliases = [a for a in ep.get("aliases") or [] if a and a != name]
            entry["aliases"] = [name, *aliases]
            svc_networks[net] = entry
            top_networks[net] = {"external": True}
        if svc_networks:
            svc["networks"] = svc_networks
            notes.append(f"Joins the existing network(s) {', '.join(top_networks)} as external, with the old name "
                         f"{name!r} as a DNS alias so other containers still find it.")
            if any("ipv4_address" in e or "ipv6_address" in e for e in svc_networks.values()):
                kept = (f" and MAC address (on {', '.join(macs)}; a per-network mac_address needs Docker 25 or "
                        "newer)" if macs else "")
                notes.append(f"Keeps the same static IP{kept}: the project can only start once the old "
                             "container is stopped (arcane_container_cutover does that).")
                if not macs:
                    notes.append("The MAC address is NOT kept (Arcane didn't report it), so a DHCP reservation "
                                 "or firewall rule tied to the MAC needs updating.")

    # Restart policy: Unraid starts its containers itself and usually leaves Docker's policy at "no".
    policy = host.get("restartPolicy") or {}
    pname = str(policy.get("name") or "no")
    if pname in ("", "no"):
        svc["restart"] = "unless-stopped"
        notes.append("Restart policy set to unless-stopped (it was 'no'; Unraid starts its own containers, a "
                     "project needs Docker to).")
    elif pname == "on-failure" and policy.get("maximumRetryCount"):
        svc["restart"] = f"on-failure:{policy['maximumRetryCount']}"
    else:
        svc["restart"] = pname

    for src_key, dst_key in (("capAdd", "cap_add"), ("capDrop", "cap_drop")):
        if host.get(src_key):
            svc[dst_key] = list(host[src_key])
    if host.get("privileged"):
        svc["privileged"] = True
    if host.get("readonlyRootfs"):
        svc["read_only"] = True
    if host.get("memory"):
        svc["mem_limit"] = int(host["memory"])
    if host.get("memorySwap"):
        svc["memswap_limit"] = int(host["memorySwap"])
    if host.get("nanoCpus"):
        svc["cpus"] = round(int(host["nanoCpus"]) / 1e9, 3)
    if host.get("cpuShares"):
        svc["cpu_shares"] = int(host["cpuShares"])

    labels = {k: v for k, v in (config.get("labels") or {}).items()
              if k not in _DROP_LABELS and not k.startswith(_DROP_LABEL_PREFIXES)}
    if labels:
        svc["labels"] = labels
    if (config.get("labels") or {}).get(UNRAID_MANAGED):
        notes.append("Dropped Unraid's net.unraid.docker.managed label so Unraid treats the new container as "
                     "not its own (its icon and WebUI labels are kept).")
    if config.get("healthcheck"):
        notes.append("Healthcheck left to the image's default.")
    notes.append("Arcane can't see devices, GPUs/runtimes, ulimits, shm_size, sysctls, extra_hosts, DNS, logging "
                 "or security options. If Unraid's template has Extra Parameters (--device, --runtime, --shm-size, "
                 "...), add them to the compose file with arcane_project_compose before the cutover.")

    # Compose interpolates `$` everywhere; only the environment references are meant to be interpolated.
    for key, value in list(svc.items()):
        if key != "environment":
            svc[key] = _escape_dollars(value)
    for idx, prefix, var, _value in cmd_secrets:
        svc["command"][idx] = _escape_dollars(prefix) + "${" + var + "}"

    doc: dict[str, Any] = {"services": {service: svc}}
    if top_networks:
        doc["networks"] = top_networks
    if external_volumes:
        doc["volumes"] = {v: {"external": True} for v in dict.fromkeys(external_volumes)}
    return doc, env_values, rows, skipped, notes
