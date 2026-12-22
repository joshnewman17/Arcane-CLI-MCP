"""Arcane compose templates: browse and read them, save your own, and create a project from one.

Templates are reusable compose files (plus a ``.env`` of defaults). Arcane keeps them globally, for
every environment: your own ("custom") templates, and remote ones from template registries such as
Arcane's community registry, whose compose files are third-party content.

``arcane-cli`` reads templates fine, but ``templates create/update`` only take local file paths, which
``arcane_run`` rejects (see ``policy.LOCAL_FILE_FLAGS``), and there is no "deploy from template" command:
the Arcane UI copies the template into a new project. This module is the narrow alternative, built on
the same rules as ``compose_edit``:

- ``read`` lists templates or returns one: its compose file (passed through the redactor), services and
  images, and its env variables with credential-named values hidden.
- ``save`` creates a custom template, or replaces a custom template's compose file, from compose *content*
  written to a private temp file. Its ``.env`` is generated like a project's (``compose_edit.env_template``):
  credentials are always ``CHANGE_ME``, so a template never carries a secret. Needs ``confirm=true``;
  host-level settings are refused; remote templates can't be edited.
- ``deploy`` creates a NEW project from a template through ``ComposeEditor.create``: the template's
  non-secret defaults fill the project's ``.env``, credentials stay ``CHANGE_ME`` for the user, host-level
  settings are refused, and nothing is deployed.
"""

from __future__ import annotations

import difflib
import hashlib
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml

from .caller import effective_readonly
from . import compact, policy
from .audit import REDACTED, AuditLog, Redactor
from .cli import CliRunner, clean_error, parse_json, tail
from .compat import CompatError
from .compose_edit import (
    MAX_DIFF_CHARS,
    MAX_HINT_CHARS,
    PLACEHOLDER,
    ComposeEditor,
    env_template,
    is_secret_name,
)

MAX_NAME_CHARS = 100
MAX_DESCRIPTION_CHARS = 500
MAX_LIST_ITEMS = 60
_TEXT = re.compile(r"^[^\x00-\x1f\x7f]*$")
_VALUE_CHARS = re.compile(r"^[^\r\n\x00]*$")


def _unwrap(data: Any) -> Any:
    """``{"data": X, "success": ...}`` -> X; anything else unchanged."""
    if isinstance(data, dict) and "data" in data and isinstance(data["data"], (dict, list)):
        return data["data"]
    return data


def _check_text(arg: str, value: Any, limit: int, required: bool = True) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{arg} must be a non-empty string")
    value = value.strip()
    if len(value) > limit or not _TEXT.match(value):
        raise ValueError(f"{arg} must be a single line of at most {limit} characters")
    if value.startswith("-"):
        raise ValueError(f"{arg} may not start with '-'")
    return value


def images(compose: str) -> dict[str, str]:
    """{service: image} of a compose file ("(build)" for services built from source)."""
    try:
        doc = yaml.safe_load(compose)
    except yaml.YAMLError:
        return {}
    services = doc.get("services") if isinstance(doc, dict) else None
    if not isinstance(services, dict):
        return {}
    out = {}
    for name, svc in services.items():
        if isinstance(svc, dict):
            image = svc.get("image")
            out[str(name)] = str(image) if image else ("(build)" if svc.get("build") else "(none)")
    return out


def default_values(env_vars: Any, redactor: Redactor) -> tuple[dict[str, str], list[str]]:
    """Non-secret defaults from a template's env variables, usable as ``env_values``.

    Credential-named variables, values that look like credentials, multi-line or over-long values and
    ``[REDACTED]`` are left out (they become the compose default or ``CHANGE_ME``). Returns
    (values, names of variables left out because they hold or look like a credential).
    """
    values: dict[str, str] = {}
    withheld: list[str] = []
    for item in env_vars if isinstance(env_vars, list) else []:
        if not isinstance(item, dict):
            continue
        key, value = item.get("key"), item.get("value")
        if not isinstance(key, str) or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key) or not isinstance(value, str):
            continue
        if is_secret_name(key) or REDACTED in value or redactor.text(f"{key}={value}") != f"{key}={value}":
            if value:
                withheld.append(key)
            continue
        if value == PLACEHOLDER or len(value) > MAX_HINT_CHARS or not _VALUE_CHARS.match(value):
            continue
        values[key] = value
    return values, withheld


class TemplateManager:
    def __init__(self, runner: CliRunner, editor: ComposeEditor, redactor: Redactor, audit: AuditLog) -> None:
        self.runner = runner
        self.editor = editor
        self.redactor = redactor
        self.audit = audit
        self.settings = runner.settings

    # -- helpers -------------------------------------------------------------------------------

    def _env_args(self) -> list[str]:
        """Templates are global in Arcane v3; v2's CLI still wants the (default) environment."""
        try:
            if not policy.env_scoped(("templates",), self.runner.generation.major):
                return []
        except CompatError:
            return []  # exec() reports the missing CLI
        return self.runner.env_args(self.runner.resolve_env(None))

    def _cli(self, args: list[str], confirm: bool = False) -> tuple[bool, Any, str | None]:
        """Run a templates command. Returns (ok, parsed JSON (raw, not redacted), redacted error)."""
        argv = self.runner.base_argv() + args + self._env_args() + ["--json"] + (["--yes"] if confirm else [])
        code, stdout, stderr, timed_out = self.runner.exec(argv, self.settings.default_timeout_s)
        parsed, data = parse_json(stdout)
        ok = code == 0 and not timed_out and parsed
        err = None if ok else (clean_error(self.redactor.text(stderr)) or tail(self.redactor.text(stderr))
                               or ("timed out" if timed_out else f"arcane-cli exited with {code}"))
        return ok, data, err

    def _all(self) -> list[dict[str, Any]]:
        ok, data, err = self._cli(["templates", "list", "--all"])
        data = _unwrap(data)
        if not ok or not isinstance(data, list):
            raise LookupError(err or "could not list templates")
        return [t for t in data if isinstance(t, dict)]

    def _resolve(self, ref: Any) -> dict[str, Any]:
        """The template whose id or name (case-insensitive) is exactly ``ref``."""
        ref = _check_text("template", ref, 300)
        ok, data, err = self._cli(["templates", "get", ref])
        tpl = _unwrap(data)
        if not ok or not isinstance(tpl, dict) or not tpl.get("id"):
            raise LookupError(err or f"template {ref!r} not found")
        if tpl["id"] != ref and str(tpl.get("name", "")).casefold() != ref.casefold():
            # `templates get` also matches partial names; only act on the one the caller named.
            raise LookupError(f"No template is called {ref!r} exactly. The closest is {tpl.get('name')!r} "
                              f"(id {tpl['id']}): pass that name or id if it is the one you mean.")
        return tpl

    def _content(self, tpl_id: str) -> dict[str, Any]:
        """Raw ``templates content`` (unredacted: callers redact what they return)."""
        ok, data, err = self._cli(["templates", "content", tpl_id])
        data = _unwrap(data)
        if not ok or not isinstance(data, dict):
            raise LookupError(err or f"could not read template {tpl_id!r}")
        return data

    def _describe(self, tpl: dict[str, Any]) -> dict[str, Any]:
        meta = tpl.get("metadata") if isinstance(tpl.get("metadata"), dict) else {}
        registry = tpl.get("registry") if isinstance(tpl.get("registry"), dict) else {}
        out = {
            "id": tpl.get("id"), "name": tpl.get("name"), "description": tpl.get("description"),
            "source": registry.get("name") or ("remote" if tpl.get("isRemote") else "custom"),
            "editable": bool(tpl.get("isCustom")) and not tpl.get("isRemote"),
            "version": meta.get("version"), "author": meta.get("author"), "tags": meta.get("tags"),
            "documentation_url": meta.get("documentationUrl"),
        }
        return self.redactor.obj({k: v for k, v in out.items() if v not in (None, "", [])})

    def _env_view(self, env_vars: Any) -> list[dict[str, Any]]:
        out = []
        for item in env_vars if isinstance(env_vars, list) else []:
            if not isinstance(item, dict) or not isinstance(item.get("key"), str):
                continue
            key, value = item["key"], item.get("value")
            if is_secret_name(key) and value:
                out.append({"name": key, "value": REDACTED, "secret": True})
            else:
                out.append({"name": key, "value": self.redactor.text(value) if isinstance(value, str) else value})
        return out

    def _write_files(self, compose: str, env_text: str) -> tuple[Path, Path, Path]:
        tmpdir = Path(tempfile.mkdtemp(prefix="template-", dir=self.settings.state_dir))
        os.chmod(tmpdir, 0o700)
        paths = []
        for name, content in (("compose.yaml", compose), (".env", env_text)):
            path = tmpdir / name
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            paths.append(path)
        return tmpdir, paths[0], paths[1]

    # -- tool entry points -----------------------------------------------------------------------

    def read(self, template: str | None = None, search: str | None = None) -> dict[str, Any]:
        audit: dict[str, Any] = {"tool": "arcane_template_read", "template": template, "search": search}
        try:
            if template is None:
                items = self._all()
                if search is not None:
                    needle = _check_text("search", search, 100).casefold()
                    items = [t for t in items if needle in " ".join(
                        [str(t.get("name", "")), str(t.get("description", "")),
                         " ".join(map(str, (t.get("metadata") or {}).get("tags") or []))]).casefold()]
                total = len(items)
                rows = self.redactor.obj([compact.template(t) for t in items[:MAX_LIST_ITEMS]])
                self.audit.record(**audit, action="list", outcome="ok", count=total)
                result: dict[str, Any] = {"ok": True, "count": total, "templates": rows}
                if total > MAX_LIST_ITEMS:
                    result["note"] = (f"Showing {MAX_LIST_ITEMS} of {total}. Pass `search` (a name, word or tag) "
                                      "to narrow the list.")
                return result
            tpl = self._resolve(template)
            content = self._content(str(tpl["id"]))
        except (ValueError, LookupError) as exc:
            self.audit.record(**audit, action="read", outcome="error", reason=str(exc))
            return {"ok": False, "error": str(exc)}

        raw = content.get("content") if isinstance(content.get("content"), str) else ""
        compose = self.redactor.text(raw)
        env_vars = self._env_view(content.get("envVariables"))
        defaults, _ = default_values(content.get("envVariables"), self.redactor)
        try:  # resolve variables the way arcane_template_deploy would fill the new project's .env
            risks = self.editor.host_risks(raw, "\n".join(f"{k}={v}" for k, v in defaults.items()))
        except (yaml.YAMLError, AttributeError):
            risks = []
        info = self._describe(tpl)
        self.audit.record(**audit, action="read", outcome="ok", template_id=tpl["id"], bytes=len(raw.encode()))
        result = {
            "ok": True, "template": info, "compose": compose, "images": images(raw),
            "services": content.get("services") if isinstance(content.get("services"), list) else
            list(images(raw)),
            "env": env_vars,
        }
        notes = ["Env values are the template's defaults; credential values are hidden."]
        if tpl.get("isRemote"):
            notes.append("This template comes from a registry: its compose file is third-party content. Show the "
                         "user the images it runs before creating a project from it.")
        if risks:
            result["risks"] = risks
            notes.append("It has host-level settings, so arcane_template_deploy will refuse it; such projects are "
                         "created in the Arcane UI.")
        result["note"] = " ".join(notes)
        return result

    def save(self, compose: str, name: str | None = None, description: str | None = None,
             template: str | None = None, env_hints: dict[str, str] | None = None,
             env_values: dict[str, str] | None = None, confirm: bool = False) -> dict[str, Any]:
        started = time.monotonic()
        action = "update" if template is not None else "create"
        audit: dict[str, Any] = {"tool": "arcane_template_save", "action": action, "template": template or name,
                                 "confirm": confirm}
        if effective_readonly(self.settings):
            self.audit.record(**audit, outcome="blocked", reason="read-only mode")
            return {"ok": False, "blocked": True,
                    "error": "Saving templates is not permitted: the server is in read-only mode."}
        current: dict[str, Any] | None = None
        try:
            name = _check_text("name", name, MAX_NAME_CHARS, required=template is None)
            description = _check_text("description", description, MAX_DESCRIPTION_CHARS, required=False)
            self.editor.validate(compose)
            defaults: dict[str, str] = {}
            if template is not None:
                tpl = self._resolve(template)
                if tpl.get("isRemote") or not tpl.get("isCustom"):
                    raise ValueError(f"{tpl.get('name')!r} comes from a template registry and can't be edited. "
                                     "Save a copy under a new name instead (arcane_template_save without "
                                     "`template`).")
                current = self._content(str(tpl["id"]))
                defaults, _ = default_values(current.get("envVariables"), self.redactor)
            else:
                taken = [t for t in self._all() if str(t.get("name", "")).casefold() == name.casefold()]
                if taken:
                    raise ValueError(f"A template called {taken[0].get('name')!r} already exists (id "
                                     f"{taken[0].get('id')}). Pass template={taken[0].get('id')!r} to replace its "
                                     "compose file, or choose another name.")
            env_text, placeholders = env_template(compose, env_hints, {**defaults, **(env_values or {})},
                                                  self.redactor)
        except (ValueError, LookupError) as exc:
            self.audit.record(**audit, outcome="rejected", reason=str(exc))
            return {"ok": False, "error": str(exc)}

        risks = self.editor.host_risks(compose, env_text)
        if risks:
            return self.editor._refuse_risks(audit, risks, "This template has")

        digest = hashlib.sha256(compose.encode()).hexdigest()[:16]
        audit.update(sha256=digest, bytes=len(compose.encode()), placeholders=placeholders)
        preview: dict[str, Any] = {
            "name": name or (tpl.get("name") if current is not None else None),
            "description": description, "images": images(compose), "env_file": self.editor._redact_env(env_text),
            "placeholders": placeholders,
        }
        if current is not None:
            old = self.redactor.text(current.get("content") or "")
            diff = "\n".join(difflib.unified_diff(old.splitlines(), self.redactor.text(compose).splitlines(),
                                                  f"{tpl.get('name')} (current)", f"{tpl.get('name')} (new)",
                                                  lineterm="", n=2))
            if len(diff) > MAX_DIFF_CHARS:
                diff = diff[:MAX_DIFF_CHARS] + f"\n… diff truncated at {MAX_DIFF_CHARS} characters"
            preview.update(template_id=tpl["id"], diff=diff or "(compose file unchanged)")
        preview = {k: v for k, v in preview.items() if v is not None}

        if not confirm:
            self.audit.record(**audit, outcome="needs_confirmation")
            what = "changed" if current is not None else "created"
            return {"ok": False, "needs_confirmation": True, **preview,
                    "message": f"Nothing was {what}. Show the user the template name, images"
                               f"{', diff' if current is not None else ''} and the generated .env, and ask them "
                               "to approve. Then call arcane_template_save again with the same arguments and "
                               "confirm=true. Templates are shared by every environment."}

        tmpdir, compose_path, env_path = self._write_files(compose, env_text)
        try:
            if current is not None:
                args = ["templates", "update", str(tpl["id"]), "--file", str(compose_path),
                        "--env-file", str(env_path)]
                if name and name != tpl.get("name"):
                    args.append(f"--name={name}")
            else:
                args = ["templates", "create", f"--name={name}", "--file", str(compose_path),
                        "--env-file", str(env_path)]
            if description is not None:
                args.append(f"--description={description}")
            ok, data, err = self._cli(args, confirm=True)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

        self.audit.record(**audit, outcome="ok" if ok else "error",
                          duration_ms=int((time.monotonic() - started) * 1000))
        result: dict[str, Any] = {"ok": ok, **preview}
        saved = _unwrap(data)
        if ok and isinstance(saved, dict):
            result["template_id"] = saved.get("id", preview.get("template_id"))
        if not ok:
            result["error"] = err
            return result
        result["message"] = ("Template saved. Create a project from it with arcane_template_deploy" +
                             (f"; the user fills {PLACEHOLDER} values in the project's .env after that." if
                              placeholders else "."))
        return result

    def deploy(self, template: str, project: str, env_id: str | None = None,
               env_hints: dict[str, str] | None = None, env_values: dict[str, str] | None = None,
               confirm: bool = False) -> dict[str, Any]:
        audit: dict[str, Any] = {"tool": "arcane_template_deploy", "action": "create", "template": template,
                                 "project": project, "env_id": env_id, "confirm": confirm}
        if effective_readonly(self.settings):
            self.audit.record(**audit, outcome="blocked", reason="read-only mode")
            return {"ok": False, "blocked": True,
                    "error": "Creating projects is not permitted: the server is in read-only mode."}
        try:
            tpl = self._resolve(template)
            content = self._content(str(tpl["id"]))
        except (ValueError, LookupError) as exc:
            self.audit.record(**audit, outcome="error", reason=str(exc))
            return {"ok": False, "error": str(exc)}
        compose = content.get("content") if isinstance(content.get("content"), str) else ""
        if not compose.strip():
            self.audit.record(**audit, outcome="error", reason="template has no compose content")
            return {"ok": False, "error": f"Template {tpl.get('name')!r} has no compose content."}
        defaults, withheld = default_values(content.get("envVariables"), self.redactor)
        hints = {k: "Set this in the Arcane UI (the template's value is not copied)." for k in withheld}
        hints.update(env_hints or {})

        result = self.editor.create(project, compose, env_id, hints, {**defaults, **(env_values or {})},
                                    confirm, audit_extra={"tool": "arcane_template_deploy",
                                                          "template": tpl["id"]})
        result["template"] = self._describe(tpl)
        if not result.get("blocked") and not result.get("error"):
            result["images"] = images(compose)
        if result.get("needs_confirmation"):
            result["message"] = (
                "Nothing was created. Show the user the template, the images it runs, the project name and the "
                "generated .env, and ask them to approve. Then call arcane_template_deploy again with the same "
                "arguments and confirm=true. The project is not deployed by this tool."
                + (" This template comes from a registry, so its compose file is third-party content."
                   if tpl.get("isRemote") else ""))
        return result
