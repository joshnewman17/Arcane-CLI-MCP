"""Inline content for the arcane-cli commands that only take a local file.

Four commands need a file on the MCP server's disk, which ``arcane_run`` rejects (``policy.LOCAL_FILE_FLAGS``):

- ``containers edit --file``: change a standalone container's settings (it is recreated).
- ``containers create --file``: create a container from the full JSON payload (healthcheck, capabilities,
  mounts, static IPs, ... that the flags don't cover).
- ``projects workspace update --file``: write a file into a project's directory (an ``include:`` file or a
  config file the stack mounts).
- ``images build --dockerfile-inline``: build an image from a Dockerfile given as text.

Each tool here takes the *content*, checks it, writes it to a private temp file under the state directory
(0700 directory, 0600 file, removed afterwards) and runs the command on exactly that file. The same rules
as ``compose_edit`` apply:

- Every write previews first and needs ``confirm=true``; all of them are blocked in read-only mode.
- Settings that give a container control of the Docker host (``hostsafety``: privileged mode, dangerous
  capabilities, mounts of the Docker socket or system paths) are refused, even with ``confirm=true``. An
  edit is refused only for such settings it *adds*.
- Credentials never pass through chat: a credential-named variable or a value that looks like one is
  refused (``CHANGE_ME`` is accepted as a placeholder for the user to fill in the Arcane UI), ``[REDACTED]``
  values can't be written back, and ``.env`` files stay in the Arcane UI.
- Nothing is redeployed or started unless the command itself does so (``containers create`` and
  ``containers edit`` do; the result says so).

Arcane's container API has no ``devices``, ``shm_size``, ``tmpfs`` size or ``ulimits`` settings, so keys it
doesn't know are refused rather than silently dropped: those stacks belong in a compose project.
"""

from __future__ import annotations

import difflib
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

from . import hostsafety
from .api import ApiClient
from .audit import REDACTED, AuditLog, Redactor
from .cli import CliRunner, clean_error, parse_json, tail
from .compose_edit import MAX_DIFF_CHARS, PLACEHOLDER, ComposeEditor, _image_repo, is_secret_name, parse_env
from .tasks import background_job

MAX_FILE_BYTES = 256 * 1024
MAX_DOCKERFILE_BYTES = 64 * 1024
MAX_PAYLOAD_BYTES = 64 * 1024
MAX_TAGS = 5

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_FILE_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_IMAGE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}$")
_TAG = re.compile(r"^[a-z0-9][a-z0-9._/:-]{0,254}$")
_GIT_URL = re.compile(r"^(https?://|git@|ssh://)[^\s]+$")
_COMPOSE_NAMES = frozenset({"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"})
_ENV_FILE = re.compile(r"(?i)^(?:\.env(?:\..*)?|.*\.env)$")
_VALUE_CHARS = re.compile(r"^[^\r\n\x00]*$")

# The fields of Arcane's container create payload (types.Container) this tool accepts. `credentials`
# (registry passwords) is left out on purpose: registries are configured in the Arcane UI.
CREATE_KEYS = frozenset({
    "name", "image", "labels", "exposedPorts", "healthcheck", "hostConfig", "networkingConfig", "ports",
    "workingDir", "user", "hostname", "domainname", "restartPolicy", "command", "cmd", "entrypoint",
    "environment", "env", "volumes", "networks", "memory", "cpus", "attachStdout", "attachStderr", "attachStdin",
    "tty", "openStdin", "stdinOnce", "networkDisabled", "privileged", "autoRemove",
})
CREATE_HOST_KEYS = frozenset({
    "portBindings", "restartPolicy", "privileged", "autoRemove", "readonlyRootfs", "publishAllPorts", "networkMode",
    "binds", "capAdd", "capDrop", "mounts", "memory", "memorySwap", "nanoCpus", "cpuShares",
})
# types.ContainerEdit; `environment` is set through env_set/env_unset so hidden values are kept.
EDIT_KEYS = frozenset({
    "name", "image", "workingDir", "user", "hostname", "command", "entrypoint", "labels", "healthcheck",
    "hostConfig", "networkingConfig", "clearHealthcheck",
})
EDIT_HOST_KEYS = frozenset({
    "binds", "mounts", "portBindings", "restartPolicy", "privileged", "capAdd", "capDrop", "autoRemove",
    "readonlyRootfs", "memory", "memorySwap", "nanoCpus", "cpuShares",
})
_MOUNT_TYPES = frozenset({"bind", "volume", "tmpfs"})
_NOT_IN_API = ("Arcane's container API has no devices, shm_size, tmpfs size, ulimits, sysctls or pid/ipc settings; "
               "a container that needs them belongs in a compose project (arcane_project_create).")
# Keys that decide which code runs, and as whom (see compose_edit.risky_service_changes).
_RUNS_KEYS = ("image", "command", "entrypoint", "user", "workingDir")


def _unwrap(data: Any) -> Any:
    if isinstance(data, dict) and "data" in data and isinstance(data["data"], (dict, list)):
        return data["data"]
    return data


def _check_name(arg: str, value: Any) -> str:
    if not isinstance(value, str) or not _NAME.match(value):
        raise ValueError(f"{arg} must be a name or id (letters, digits, '.', '_', '-')")
    return value


def _check_content(arg: str, value: Any, limit: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{arg} must be a non-empty string")
    if len(value.encode()) > limit:
        raise ValueError(f"{arg} is larger than {limit // 1024} KiB")
    if "\x00" in value:
        raise ValueError(f"{arg} may not contain NUL bytes")
    if REDACTED in value:
        raise ValueError(f"{arg} contains {REDACTED!r}: a hidden value can't be written back through MCP. Keep "
                         "secrets in the project's .env (Arcane UI) and reference them instead.")
    return value


def _env_name(item: str) -> str:
    return item.split("=", 1)[0]


def _check_env_value(arg: str, key: str, value: str, redactor: Redactor) -> None:
    """Refuse credentials passed through chat; ``CHANGE_ME`` is fine (the user fills it in the Arcane UI)."""
    if value == PLACEHOLDER:
        return
    if is_secret_name(key):
        raise ValueError(f"{arg} {key!r} looks like a credential: set it to {PLACEHOLDER} and have the user fill "
                         "it in the Arcane UI, or leave it out")
    if redactor.text(f"{key}={value}") != f"{key}={value}" or redactor.text(value) != value:
        raise ValueError(f"{arg} {key!r} has a value that looks like a credential: leave it out so the user "
                         "enters it in the Arcane UI")


def _check_env_list(arg: str, items: Any, redactor: Redactor) -> list[str]:
    if not isinstance(items, list) or not all(isinstance(i, str) for i in items):
        raise ValueError(f"{arg} must be a list of KEY=VALUE strings")
    for item in items:
        key, eq, value = item.partition("=")
        if not eq or not _ENV_KEY.match(key) or not _VALUE_CHARS.match(value):
            raise ValueError(f"{arg} entry {item[:40]!r} must be a single-line KEY=VALUE")
        _check_env_value(arg, key, value, redactor)
    return items


def _display_env(items: Any, redactor: Redactor) -> Any:
    """An environment list for display: credential-named values hidden (any key case)."""
    if not isinstance(items, list):
        return items
    out = []
    for item in items:
        if isinstance(item, str) and "=" in item:
            key, _, value = item.partition("=")
            out.append(f"{key}={REDACTED}" if is_secret_name(key) and value and value != PLACEHOLDER
                       else redactor.text(item))
        else:
            out.append(item)
    return out


def _risk_lines(where: str, host: dict[str, Any], privileged: Any = None,
                volumes: list[Any] | None = None) -> list[str]:
    """Host-takeover settings in a container spec (create payload or editable config), one stable line each."""
    risks: list[str] = []
    if privileged is True or host.get("privileged") is True:
        risks.append(f"{where}: privileged mode")
    for cap in host.get("capAdd") or []:
        if not isinstance(cap, str) or hostsafety.dangerous_cap(cap):
            risks.append(f"{where}: cap_add {cap}")
    for entry in [*(host.get("binds") or []), *(volumes or [])]:
        source = entry.split(":", 1)[0] if isinstance(entry, str) else ""
        reason = hostsafety.dangerous_mount(source) if isinstance(entry, str) else "has an invalid volume entry"
        if reason:
            risks.append(f"{where}: {reason}")
    for mount in host.get("mounts") or []:
        if not isinstance(mount, dict) or mount.get("type") not in _MOUNT_TYPES:
            risks.append(f"{where}: mount of type {mount.get('type') if isinstance(mount, dict) else mount!r}")
            continue
        if mount.get("type") == "bind":
            reason = hostsafety.dangerous_mount(str(mount.get("source") or ""))
            if reason or not str(mount.get("source") or "").startswith("/"):
                risks.append(f"{where}: {reason or 'bind mount without an absolute host path'}")
    return risks


def _check_keys(arg: str, spec: Any, allowed: frozenset[str], host_allowed: frozenset[str]) -> dict[str, Any]:
    if not isinstance(spec, dict) or not spec:
        raise ValueError(f"{arg} must be a non-empty JSON object")
    if len(json.dumps(spec).encode()) > MAX_PAYLOAD_BYTES:
        raise ValueError(f"{arg} is larger than {MAX_PAYLOAD_BYTES // 1024} KiB")
    if REDACTED in json.dumps(spec):
        raise ValueError(f"{arg} contains {REDACTED!r}: a hidden value can't be written back through MCP")
    if "credentials" in spec:
        raise ValueError("credentials (registry passwords) can't be passed through MCP: add the registry in the "
                         "Arcane UI (Settings > Registries) and Arcane uses it to pull")
    unknown = sorted(set(spec) - allowed)
    host = spec.get("hostConfig")
    if host is not None and not isinstance(host, dict):
        raise ValueError(f"{arg}.hostConfig must be an object")
    unknown_host = sorted(set(host or {}) - host_allowed)
    if unknown or unknown_host:
        names = ", ".join(unknown + [f"hostConfig.{k}" for k in unknown_host])
        raise ValueError(f"{arg} has keys Arcane doesn't accept here: {names}. Allowed: {', '.join(sorted(allowed))}"
                         f"; hostConfig: {', '.join(sorted(host_allowed))}. {_NOT_IN_API}")
    return spec


class InlineTools:
    def __init__(self, runner: CliRunner, api: ApiClient, editor: ComposeEditor, redactor: Redactor,
                 audit: AuditLog) -> None:
        self.runner = runner
        self.api = api
        self.editor = editor
        self.redactor = redactor
        self.audit = audit
        self.settings = runner.settings

    # -- helpers -------------------------------------------------------------------------------

    def _readonly(self, audit: dict[str, Any], what: str) -> dict[str, Any] | None:
        if not self.settings.readonly:
            return None
        self.audit.record(**audit, outcome="blocked", reason="read-only mode")
        return {"ok": False, "blocked": True, "error": f"{what} is not permitted: the server is in read-only mode."}

    def _cli(self, args: list[str], env: str, timeout: int | None = None) -> tuple[int | None, str, str, bool]:
        argv = self.runner.base_argv() + args + self.runner.env_args(env) + ["--json"]
        return self.runner.exec(argv, timeout or self.settings.default_timeout_s)

    def _cli_json(self, args: list[str], env: str) -> Any:
        """Raw (unredacted) JSON of a read command, for server-side use; raises LookupError on failure."""
        code, stdout, stderr, _ = self._cli(args, env)
        parsed, data = parse_json(stdout)
        if code != 0 or not parsed:
            raise LookupError(clean_error(self.redactor.text(stderr)) or f"`{' '.join(args[:2])}` failed")
        return _unwrap(data)

    def _with_file(self, prefix: str, name: str, content: str, args: list[str], env: str,
                   timeout: int | None = None) -> tuple[int | None, str, str, bool]:
        """Write ``content`` to a private temp file ``name`` and run ``args`` with ``{file}`` replaced by its path."""
        tmpdir = Path(tempfile.mkdtemp(prefix=prefix, dir=self.settings.state_dir))
        try:
            os.chmod(tmpdir, 0o700)
            path = tmpdir / name
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            argv = [str(path) if a == "{file}" else a for a in args] + ["--yes"]
            return self._cli(argv, env, timeout)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def _finish(self, audit: dict[str, Any], started: float, code: int | None, stdout: str, stderr: str,
                timed_out: bool, result: dict[str, Any]) -> dict[str, Any]:
        ok = code == 0 and not timed_out
        self.audit.record(**audit, outcome="ok" if ok else "error", exit_code=code,
                          duration_ms=int((time.monotonic() - started) * 1000))
        result = {"ok": ok, "exit_code": code, **result}
        parsed, data = parse_json(stdout)
        if parsed and isinstance(data, (dict, list)):
            result["data"] = self.redactor.obj(_unwrap(data))
        if not ok:
            result.pop("message", None)
            result["error"] = (clean_error(self.redactor.text(stderr)) or
                               ("Timed out; it may still be running in Arcane: check `activities list`."
                                if timed_out else f"arcane-cli exited with code {code}"))
        elif stderr.strip():
            result["stderr_tail"] = tail(self.redactor.text(stderr))
        return result

    def _is_self(self, container: str, env: str) -> bool:
        s = self.settings
        return env == (s.self_env or s.default_env) and self.runner._is_self_container(container, env)

    @staticmethod
    def _diff(before: str, after: str, a: str, b: str) -> str:
        diff = "\n".join(difflib.unified_diff(before.splitlines(), after.splitlines(), a, b, lineterm="", n=2))
        if len(diff) > MAX_DIFF_CHARS:
            diff = diff[:MAX_DIFF_CHARS] + f"\n… diff truncated at {MAX_DIFF_CHARS} characters"
        return diff

    def _show(self, config: dict[str, Any]) -> dict[str, Any]:
        """A container config for display: environment values with credential names hidden, then redacted."""
        shown = dict(config)
        if "environment" in shown:
            shown["environment"] = _display_env(shown["environment"], self.redactor)
        return self.redactor.obj(shown)

    # -- containers edit -------------------------------------------------------------------------

    def container_edit(self, container: str, changes: dict[str, Any] | None = None,
                       env_set: dict[str, str] | None = None, env_unset: list[str] | None = None,
                       env_id: str | None = None, confirm: bool = False) -> dict[str, Any]:
        started = time.monotonic()
        writing = bool(changes or env_set or env_unset)
        audit: dict[str, Any] = {"tool": "arcane_container_edit", "action": "edit" if writing else "read",
                                 "container": container, "env_id": env_id, "confirm": confirm}
        if writing and (blocked := self._readonly(audit, "Editing containers")):
            return blocked
        try:
            _check_name("container", container)
            env = self.runner.resolve_env(env_id)
            audit["env_id"] = env
            current = self._cli_json(["containers", "edit", container], env)
            if not isinstance(current, dict):
                raise LookupError(f"container {container!r}: unexpected response from Arcane")
        except (ValueError, LookupError) as exc:
            self.audit.record(**audit, outcome="error", reason=str(exc))
            return {"ok": False, "error": str(exc)}

        project = current.get("composeProject")
        shown = self._show({k: v for k, v in current.items() if k not in ("running",)})
        if not writing:
            self.audit.record(**audit, outcome="ok")
            note = ("Editable settings of this container. To change some, call again with `changes` (only the "
                    "fields to change) and/or env_set/env_unset; the preview shows a diff.")
            if current.get("isCompose") or project:
                note = (f"This container belongs to the compose project {project!r}: change it with "
                        "arcane_project_compose (an edit here would be undone by the next redeploy).")
            elif current.get("editDisabled"):
                note = "Arcane doesn't allow editing this container."
            return {"ok": True, "container": container, "env_id": env, "config": shown, "note": note}

        if current.get("isCompose") or project:
            self.audit.record(**audit, outcome="rejected", reason="compose container")
            return {"ok": False, "error": f"{container!r} belongs to the compose project {project!r}. Change its "
                                          "compose file with arcane_project_compose instead; an edit here would "
                                          "be undone by the next redeploy."}
        if current.get("editDisabled"):
            self.audit.record(**audit, outcome="rejected", reason="edit disabled")
            return {"ok": False, "error": "Arcane doesn't allow editing this container."}

        try:
            payload = dict(_check_keys("changes", changes, EDIT_KEYS, EDIT_HOST_KEYS)) if changes else {}
            for key in ("name", "image", "user", "workingDir", "hostname"):
                if key in payload and not isinstance(payload[key], str):
                    raise ValueError(f"changes.{key} must be a string")
            if "name" in payload:
                _check_name("changes.name", payload["name"])
            if "image" in payload and not _IMAGE.match(payload["image"]):
                raise ValueError("changes.image must be an image reference like nginx:1.27")
            if env_set or env_unset:
                if env_set is not None and not isinstance(env_set, dict):
                    raise ValueError("env_set must be an object of VAR names to strings")
                if env_unset is not None and (not isinstance(env_unset, list)
                                              or not all(isinstance(k, str) for k in env_unset)):
                    raise ValueError("env_unset must be a list of variable names")
                additions = _check_env_list("env_set", [f"{k}={v}" for k, v in (env_set or {}).items()],
                                            self.redactor)
                drop = set(env_unset or []) | {_env_name(a) for a in additions}
                kept = [e for e in current.get("environment") or [] if _env_name(str(e)) not in drop]
                payload["environment"] = kept + additions
        except ValueError as exc:
            self.audit.record(**audit, outcome="rejected", reason=str(exc))
            return {"ok": False, "error": str(exc)}

        # What the container would look like (for the risk check and the diff).
        after = {**current, **{k: v for k, v in payload.items() if k not in ("hostConfig", "clearHealthcheck")}}
        after["hostConfig"] = {**(current.get("hostConfig") or {}), **(payload.get("hostConfig") or {})}
        if payload.get("clearHealthcheck"):
            after.pop("healthcheck", None)
        before_risks = set(_risk_lines(f"container {container}", current.get("hostConfig") or {}))
        added = [r for r in _risk_lines(f"container {container}", after["hostConfig"]) if r not in before_risks]
        if added:
            return self.editor._refuse_risks(audit, added, "This change adds")
        if before_risks:
            changed = [k for k in _RUNS_KEYS if k in payload and (
                _image_repo(str(payload[k])) != _image_repo(str(current.get(k) or "")) if k == "image"
                else payload[k] != current.get(k))]
            if changed:
                return self.editor._refuse_risks(
                    audit, [f"container {container}: changes {k}" for k in changed],
                    "This change alters what runs in a container with")

        diff = self._diff(json.dumps(self._show(current), indent=2, sort_keys=True),
                          json.dumps(self._show(after), indent=2, sort_keys=True),
                          f"{container} (current)", f"{container} (new)")
        if not diff:
            self.audit.record(**audit, outcome="unchanged")
            return {"ok": True, "unchanged": True, "message": "The container already has these settings."}
        if self._is_self(container, env):
            self.audit.record(**audit, outcome="self_target", reason="the MCP server's own container")
            return {"ok": False, "self_target": True, "error": "This is the MCP server's own container: editing it "
                    "recreates it and would cut this call off. Make the change in the Arcane UI."}
        audit["sha256"] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()[:16]
        if not confirm:
            self.audit.record(**audit, outcome="needs_confirmation")
            return {"ok": False, "needs_confirmation": True, "container": container, "env_id": env, "diff": diff,
                    "message": "Nothing was changed. Show the user this diff and ask them to approve it, then call "
                               "arcane_container_edit again with the same arguments and confirm=true. Applying it "
                               "recreates the container (it restarts and gets a new ID; data kept only inside the "
                               "container, not in a volume, is lost)."}

        code, stdout, stderr, timed_out = self._with_file(
            "container-edit-", "edit.json", json.dumps(payload), ["containers", "edit", container, "--file", "{file}"],
            env, self.runner.timeout_for(("containers", "update")))
        result = self._finish(audit, started, code, stdout, stderr, timed_out,
                              {"container": container, "env_id": env, "diff": diff})
        if result["ok"]:
            result["message"] = "Container edited and recreated with the new settings."
        return result

    # -- containers create -----------------------------------------------------------------------

    def container_create(self, spec: dict[str, Any], env_id: str | None = None,
                         confirm: bool = False) -> dict[str, Any]:
        started = time.monotonic()
        name = spec.get("name") if isinstance(spec, dict) else None
        audit: dict[str, Any] = {"tool": "arcane_container_create", "action": "create", "container": name,
                                 "env_id": env_id, "confirm": confirm}
        if blocked := self._readonly(audit, "Creating containers"):
            return blocked
        try:
            spec = dict(_check_keys("spec", spec, CREATE_KEYS, CREATE_HOST_KEYS))
            _check_name("spec.name", spec.get("name"))
            if not isinstance(spec.get("image"), str) or not _IMAGE.match(spec["image"]):
                raise ValueError("spec.image must be an image reference like nginx:1.27")
            if spec.get("env") and spec.get("environment"):
                raise ValueError("give spec.environment or spec.env, not both")
            env_list = _check_env_list("spec.environment", spec.get("environment") or spec.get("env") or [],
                                       self.redactor)
            placeholders = [_env_name(e) for e in env_list if e.partition("=")[2] == PLACEHOLDER]
            volumes = spec.get("volumes") or []
            if not isinstance(volumes, list):
                raise ValueError("spec.volumes must be a list of source:target[:options] strings")
            env = self.runner.resolve_env(env_id)
            audit["env_id"] = env
        except ValueError as exc:
            self.audit.record(**audit, outcome="rejected", reason=str(exc))
            return {"ok": False, "error": str(exc)}

        risks = _risk_lines(f"container {spec['name']}", spec.get("hostConfig") or {}, spec.get("privileged"), volumes)
        if risks:
            return self.editor._refuse_risks(audit, risks, "This container has")
        code, stdout, _, _ = self._cli(["containers", "get", spec["name"]], env)
        if code == 0 and parse_json(stdout)[0]:
            self.audit.record(**audit, outcome="rejected", reason="container exists")
            return {"ok": False, "error": f"A container named {spec['name']!r} already exists. Use "
                                          "arcane_container_edit to change it."}

        shown = self._show({**spec, **({"environment": env_list} if env_list else {})})
        shown.pop("env", None)
        audit["sha256"] = hashlib.sha256(json.dumps(spec, sort_keys=True).encode()).hexdigest()[:16]
        preview = {"container": spec["name"], "env_id": env, "image": spec["image"], "spec": shown}
        if placeholders:
            preview["placeholders"] = placeholders
        if not confirm:
            self.audit.record(**audit, outcome="needs_confirmation")
            msg = ("Nothing was created. Show the user the image and settings and ask them to approve, then call "
                   "arcane_container_create again with the same spec and confirm=true. Arcane pulls the image if "
                   "needed and starts the container right away.")
            if placeholders:
                msg += (f" {', '.join(placeholders)} will be {PLACEHOLDER}: the user sets the real values in the "
                        "Arcane UI (container > Edit) afterwards.")
            return {"ok": False, "needs_confirmation": True, **preview, "message": msg}

        code, stdout, stderr, timed_out = self._with_file(
            "container-create-", "container.json", json.dumps(spec), ["containers", "create", "--file", "{file}"],
            env, self.runner.timeout_for(("containers", "update")))
        result = self._finish(audit, started, code, stdout, stderr, timed_out, preview)
        if result["ok"]:
            result["message"] = "Container created and started."
            if placeholders:
                result["message"] += (f" Ask the user to replace {PLACEHOLDER} in {', '.join(placeholders)} in the "
                                      "Arcane UI.")
        return result

    # -- projects workspace -------------------------------------------------------------------

    def _project(self, project: str, env: str) -> dict[str, Any]:
        data = self._cli_json(["projects", "get", project], env)
        if not isinstance(data, dict) or not data.get("id"):
            raise LookupError(f"project {project!r} not found")
        return data

    def _workspace(self, env: str, project_id: str) -> list[dict[str, Any]]:
        r = self.api.get(f"/api/environments/{env}/projects/{project_id}/workspace", compact=False)
        if not r.get("ok"):
            raise LookupError(r.get("error") or f"Arcane returned HTTP {r.get('status')} for the project workspace")
        data = _unwrap(r.get("data") or {})
        files = data.get("files") if isinstance(data, dict) else None
        return [f for f in files or [] if isinstance(f, dict)]

    def _file_content(self, project: str, name: str, env: str) -> str:
        data = self._cli_json(["projects", "workspace", "cat", project, name], env)
        if isinstance(data, dict):
            if data.get("readOnlyReason") and not data.get("content"):
                raise LookupError(f"{name} can't be shown as text ({data['readOnlyReason']})")
            return str(data.get("content") or "")
        return str(data)

    def project_file(self, project: str, file: str | None = None, content: str | None = None,
                     env_id: str | None = None, confirm: bool = False) -> dict[str, Any]:
        started = time.monotonic()
        writing = content is not None
        audit: dict[str, Any] = {"tool": "arcane_project_file", "action": "write" if writing else "read",
                                 "project": project, "file": file, "env_id": env_id, "confirm": confirm}
        if writing and (blocked := self._readonly(audit, "Writing project files")):
            return blocked
        try:
            _check_name("project", project)
            if isinstance(file, str) and _ENV_FILE.match(file.rsplit("/", 1)[-1]):
                raise ValueError(f"{file} is an env file: it holds secrets and is only edited in the Arcane UI")
            if file is not None and (not isinstance(file, str) or not _FILE_NAME.match(file)):
                raise ValueError("file must be a file name in the project's top folder, e.g. 'db.yaml' (no '/'; "
                                 "Arcane writes workspace files at the top level only)")
            if writing and file is None:
                raise ValueError("file is required to write")
            env = self.runner.resolve_env(env_id)
            audit["env_id"] = env
            info = self._project(project, env)
            files = self._workspace(env, info["id"])
        except (ValueError, LookupError) as exc:
            self.audit.record(**audit, outcome="error", reason=str(exc))
            return {"ok": False, "error": str(exc)}

        entry = next((f for f in files if f.get("relativePath") == file and not f.get("isDirectory")), None)
        if not writing:
            if file is None:
                self.audit.record(**audit, outcome="ok")
                rows = [{k: f[k] for k in ("relativePath", "size", "isDirectory", "editable", "readOnlyReason")
                         if f.get(k) not in (None, "", False)} for f in files
                        if not _ENV_FILE.match(str(f.get("name") or f.get("relativePath") or "").rsplit("/", 1)[-1])]
                return {"ok": True, "project": project, "env_id": env, "files": self.redactor.obj(rows),
                        "note": "Files in the project's folder. .env files are not shown or edited here."}
            if entry is None:
                self.audit.record(**audit, outcome="error", reason="not found")
                return {"ok": False, "error": f"{file} is not in the top folder of project {project!r}."}
            try:
                text = self._file_content(project, file, env)
            except LookupError as exc:
                self.audit.record(**audit, outcome="error", reason=str(exc))
                return {"ok": False, "error": str(exc)}
            self.audit.record(**audit, outcome="ok", bytes=len(text.encode()))
            return {"ok": True, "project": project, "env_id": env, "file": file,
                    "content": self.redactor.text(text), "editable": bool(entry.get("editable"))}

        compose_names = _COMPOSE_NAMES | {str(info.get("composeFileName") or "")}
        try:
            if file in compose_names:
                raise ValueError(f"{file} is the project's compose file: use arcane_project_compose")
            _check_content("content", content, MAX_FILE_BYTES)
            if self.redactor.text(content) != content:
                raise ValueError("content looks like it contains credentials. Keep secrets in the project's .env "
                                 "(Arcane UI) and reference them as ${VAR} instead.")
            if entry is not None and (entry.get("editable") is False or entry.get("readOnlyReason")):
                raise ValueError(f"Arcane doesn't allow editing {file} ({entry.get('readOnlyReason') or 'read-only'})")
            current = self._file_content(project, file, env) if entry is not None else ""
        except (ValueError, LookupError) as exc:
            self.audit.record(**audit, outcome="rejected", reason=str(exc))
            return {"ok": False, "error": str(exc)}

        if file.endswith((".yaml", ".yml")):
            try:
                doc = yaml.safe_load(content)
            except yaml.YAMLError as exc:
                self.audit.record(**audit, outcome="rejected", reason="invalid YAML")
                return {"ok": False, "error": f"content is not valid YAML: {str(exc).splitlines()[0]}"}
            if isinstance(doc, dict) and "services" in doc:
                env_text = self.editor._env_content(env, info["id"])
                try:
                    before = set(hostsafety.compose_risks(yaml.safe_load(current), parse_env(env_text or "")))
                except yaml.YAMLError:
                    before = set()
                added = [r for r in hostsafety.compose_risks(doc, parse_env(env_text or "")) if r not in before]
                if added:
                    return self.editor._refuse_risks(audit, added, "This file adds")

        diff = self._diff(self.redactor.text(current), self.redactor.text(content),
                          f"{project}/{file} (current)" if entry else "/dev/null", f"{project}/{file} (new)")
        if not diff:
            self.audit.record(**audit, outcome="unchanged")
            return {"ok": True, "unchanged": True, "message": f"{file} already has this content."}
        audit.update(sha256=hashlib.sha256(content.encode()).hexdigest()[:16], bytes=len(content.encode()))
        result = {"project": project, "env_id": env, "file": file, "new_file": entry is None, "diff": diff}
        if not confirm:
            self.audit.record(**audit, outcome="needs_confirmation")
            return {"ok": False, "needs_confirmation": True, **result,
                    "message": "Nothing was changed. Show the user this diff and ask them to approve it, then call "
                               "arcane_project_file again with the same content and confirm=true. The project is "
                               "not redeployed."}
        code, stdout, stderr, timed_out = self._with_file(
            "workspace-", file, content, ["projects", "workspace", "update", project, "--file", "{file}"], env)
        result = self._finish(audit, started, code, stdout, stderr, timed_out, result)
        if result["ok"]:
            result["message"] = (f"{file} saved. Running containers are unchanged until the project is redeployed: "
                                 f"ask the user, then run arcane_run ['projects', 'redeploy', '{project}'].")
        return result

    # -- images build --------------------------------------------------------------------------

    def image_build(self, dockerfile: str, tags: list[str], context: str | None = None,
                    project: str | None = None, build_args: dict[str, str] | None = None,
                    target: str | None = None, no_cache: bool = False, pull: bool = False,
                    env_id: str | None = None, confirm: bool = False) -> dict[str, Any]:
        started = time.monotonic()
        audit: dict[str, Any] = {"tool": "arcane_image_build", "action": "build", "tags": tags, "context": context,
                                 "project": project, "env_id": env_id, "confirm": confirm}
        if blocked := self._readonly(audit, "Building images"):
            return blocked
        try:
            _check_content("dockerfile", dockerfile, MAX_DOCKERFILE_BYTES)
            if not re.search(r"(?im)^\s*FROM\s+\S", dockerfile):
                raise ValueError("dockerfile has no FROM line")
            if self.redactor.text(dockerfile) != dockerfile:
                raise ValueError("dockerfile looks like it contains a credential; images keep every layer, so "
                                 "secrets don't belong in a Dockerfile")
            if not isinstance(tags, list) or not tags or len(tags) > MAX_TAGS or not all(
                    isinstance(t, str) and _TAG.match(t) for t in tags):
                raise ValueError(f"tags must be 1-{MAX_TAGS} lowercase image references, e.g. ['myapp:1.0']")
            if (context is None) == (project is None):
                raise ValueError("give exactly one build context: `project` (an existing project's folder, for a "
                                 "Dockerfile that copies nothing or only that project's files) or `context` (a git "
                                 "repository URL)")
            if context is not None and (not isinstance(context, str) or not _GIT_URL.match(context)):
                raise ValueError("context must be a git repository URL (https://, ssh:// or git@); for a folder on "
                                 "the server, use `project`")
            if target is not None and (not isinstance(target, str) or not _NAME.match(target)):
                raise ValueError("target must be a build stage name")
            if not isinstance(build_args or {}, dict):
                raise ValueError("build_args must be an object of names to strings")
            args = _check_env_list("build_args", [f"{k}={v}" for k, v in (build_args or {}).items()], self.redactor)
            if any(v == PLACEHOLDER for v in (build_args or {}).values()):
                raise ValueError("build_args can't hold placeholders: build arguments are baked into the image")
            env = self.runner.resolve_env(env_id)
            audit["env_id"] = env
            if project is not None:
                _check_name("project", project)
                self._check_project_copy(dockerfile)
                path = str(self._project(project, env).get("path") or "")
                if not path.startswith("/"):
                    raise LookupError(f"Arcane didn't report a folder for project {project!r}")
                build_context = path
            else:
                build_context = context
        except (ValueError, LookupError) as exc:
            self.audit.record(**audit, outcome="rejected", reason=str(exc))
            return {"ok": False, "error": str(exc)}

        cmd = ["images", "build", build_context, "--dockerfile-inline", "{file}", "--load"]
        for tag in tags:
            cmd += ["--tag", tag]
        for arg in args:
            cmd += ["--build-arg", arg]
        if target:
            cmd += ["--target", target]
        if no_cache:
            cmd.append("--no-cache")
        if pull:
            cmd.append("--pull")
        bases = re.findall(r"(?im)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", dockerfile)
        preview = {"env_id": env, "tags": tags, "context": f"project {project}" if project else context,
                   "base_images": bases, "dockerfile": dockerfile}
        audit["sha256"] = hashlib.sha256(dockerfile.encode()).hexdigest()[:16]
        if not confirm:
            self.audit.record(**audit, outcome="needs_confirmation")
            return {"ok": False, "needs_confirmation": True, **preview,
                    "message": "Nothing was built. Show the user the Dockerfile and tags and ask them to approve, "
                               "then call arcane_image_build again with the same arguments and confirm=true. The "
                               "image is built on the Docker host and loaded there (not pushed); nothing is started."}
        # Confirmed and validated: a client that can poll gets a background task from here (tasks.py).
        with background_job(f"image build of {', '.join(tags)}"):
            code, stdout, stderr, timed_out = self._with_file(
                "build-", "Dockerfile", dockerfile, cmd, env, self.runner.timeout_for(("images", "build")))
        preview.pop("dockerfile")
        result = self._finish(audit, started, code, stdout, stderr, timed_out, preview)
        if isinstance(result.get("data"), list) and len(result["data"]) > 20:
            result["data"] = result["data"][-20:]  # the last progress frames hold the outcome
        if result["ok"]:
            result["message"] = (f"Built {', '.join(tags)} on the Docker host. Use it in a project's compose file "
                                 "(image: " + tags[0] + ") or with arcane_container_create.")
        return result

    @staticmethod
    def _check_project_copy(dockerfile: str) -> None:
        """With a project folder as the build context, COPY/ADD may not pull in the whole folder or its .env."""
        for line in re.findall(r"(?im)^\s*(?:COPY|ADD)\s+(.+)$", dockerfile):
            parts = [p for p in line.split() if not p.startswith("--")]
            if "--from" in line or len(parts) < 2:
                continue
            for src in parts[:-1]:
                src = src.strip("\"'[],")
                if re.match(r"^https?://", src):
                    continue
                name = src.rstrip("/").rsplit("/", 1)[-1]
                if src in (".", "./", "*", "./*") or _ENV_FILE.match(name) or "*" in src:
                    raise ValueError(f"COPY/ADD {src} would copy the project's .env (its secrets) into the image. "
                                     "Copy the files the image needs by name.")
        for opts in re.findall(r"(?i)--mount=(\S+)", dockerfile):
            # A mount without type= is a bind mount of the build context, which includes the project's .env.
            if not re.search(r"(?i)(^|,)type=(cache|tmpfs)(,|$)", opts) and not re.search(r"(?i)(^|,)from=", opts):
                raise ValueError("RUN --mount of the build context can read the project's .env; copy the files "
                                 "the build needs by name instead (type=cache and type=tmpfs mounts are fine)")

