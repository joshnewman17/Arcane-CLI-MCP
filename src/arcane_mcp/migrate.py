"""``arcane_project_migrate``: copy or move several projects to another agent, one at a time, on the server.

For each project, in the order given:

1. ``projects copy|move <id> --to <agent> --start=false``: Arcane sends the project folder (compose files and
   ``.env``) and, with ``--volumes``, its named volumes' data from agent to agent. This server only sees the
   preflight checks and an activity id, which it follows until the transfer is done.
2. The target's ``.env`` is compared with the source's on the server (names only in the result).
3. The agreed edits are applied to the stopped target in one ``projects update``: ``.env`` values set or removed,
   and plain-text replacements in the compose file (a new appdata path, ``${APPDATA}``, ...).
4. With ``start`` (the default) the target is brought up and must be running (and healthy, where a healthcheck
   exists) before the next project starts.

It stops at the first failure; the projects after it are not touched. Before any of that, ``global_vars`` are
created as Arcane global variables scoped to the target agent (``variables create --agent``), and the run waits
until Arcane reports them synced there.

Every ``.env`` value stays on the server. Settings the caller passes (``env_set``, ``global_vars``) are shown back
because the caller supplied them, but names that look like credentials are refused: those go through
``arcane_env_fill`` with ``kind="secrets"`` after the move. Results, previews and audit records are sealed
against the projects' own ``.env`` values (``EnvTools._result``), and compose diffs only show changed lines,
scrubbed of those values.
"""

from __future__ import annotations

import difflib
import re
import time
from collections.abc import Callable
from typing import Any

import httpx
import yaml

from .caller import effective_readonly, readonly_cause
from . import hostsafety
from . import tasks as tasks_mod
from .audit import AuditLog, Redactor
from .cli import CliRunner, clean_error, parse_json
from .compose_edit import MAX_DIFF_CHARS, ComposeEditor, is_secret_name, parse_env
from .compat import CompatError
from .envcopy import _ENV_LINE, _PROJECT, _VAR_KEY, EnvTools, env_line, public_tokens, read_env, sensitive
from .sequence import UpdateSequence

Item = dict[str, Any]

MAX_PROJECTS = 20
MAX_EDITS = 50
MAX_VALUE_CHARS = 1024
POLL_S = 5
TRANSFER_TIMEOUT_S = 3600
SYNC_TIMEOUT_S = 120
HEADER = "Set by arcane_project_migrate"
MODES = ("copy", "move")
TERMINAL = {"success", "failed", "cancelled"}
# `${NAME}` references in a value: written double-quoted so compose interpolates them (a global or another
# variable of the same .env). Anything else with `$` in it is written literally, as arcane_env_fill does.
_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
# Compose references without a default, which are empty on the target when nothing sets them.
_BARE_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?\?[^}]*)?\}")
_ITEM_KEYS = {"project", "name", "env_set", "env_unset", "compose_replace"}


# -- .env text -------------------------------------------------------------------------------------------------

def value_line(key: str, value: str) -> str | None:
    """``KEY=value`` for a value the caller supplied. ``${NAME}`` references stay live (double-quoted, so compose
    interpolates them); any other value is written so it reads back exactly (``env_line``)."""
    if not _VAR_KEY.match(key) or any(c in value for c in "\r\n\x00"):
        return None
    refs = _REF.findall(value)
    if refs and value.count("$") == len(refs) and not any(c in value for c in '"\\`'):
        return f'{key}="{value}"'
    return env_line(key, value)


def edit_env(text: str, lines: dict[str, str], unset: set[str]) -> str:
    """``text`` with ``lines`` ({key: full line}) applied and ``unset`` keys removed. An existing key's last line is
    replaced (earlier duplicates dropped); new keys are appended under a header. Comments stay as they are."""
    rows = (text or "").splitlines()
    where: dict[str, list[int]] = {}
    for i, line in enumerate(rows):
        m = _ENV_LINE.match(line)
        if m and not line.lstrip().startswith("#"):
            where.setdefault(m.group(1), []).append(i)
    drop: set[int] = set()
    for key in unset:
        drop.update(where.get(key, []))
    new: list[str] = []
    for key, line in lines.items():
        if key in where:
            *earlier, last = where[key]
            rows[last] = line
            drop.update(earlier)
        else:
            new.append(line)
    out = [line for i, line in enumerate(rows) if i not in drop]
    if new:
        if out and out[-1].strip():
            out.append("")
        out.append(f"# {HEADER}")
        out.extend(new)
    return "\n".join(out) + "\n"


def replace_all(text: str, pairs: dict[str, str]) -> tuple[str, list[Item]]:
    """``text`` with each ``old`` -> ``new`` applied in order, and how often each matched."""
    counts = []
    for old, new in pairs.items():
        counts.append({"from": old, "to": new, "count": text.count(old)})
        text = text.replace(old, new)
    return text, counts


# -- argument checks -------------------------------------------------------------------------------------------

def _str_map(arg: str, value: Any, *, keys_are_vars: bool) -> dict[str, str]:
    if value in (None, {}):
        return {}
    if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
        raise ValueError(f"{arg} must be a map of strings")
    if len(value) > MAX_EDITS:
        raise ValueError(f"{arg}: at most {MAX_EDITS} entries")
    for k, v in value.items():
        if keys_are_vars and not _VAR_KEY.match(k):
            raise ValueError(f"{arg}: {k!r} is not a valid variable name")
        if not keys_are_vars and (not k or any(c in k for c in "\r\n")):
            raise ValueError(f"{arg}: the text to replace must be non-empty and on one line")
        if len(v) > MAX_VALUE_CHARS or any(c in v for c in "\r\n\x00"):
            raise ValueError(f"{arg}: the value for {k!r} must be one line of at most {MAX_VALUE_CHARS} characters")
    return dict(value)


def _name_list(arg: str, value: Any) -> list[str]:
    if value in (None, []):
        return []
    if not isinstance(value, list) or not all(isinstance(k, str) and _VAR_KEY.match(k) for k in value):
        raise ValueError(f"{arg} must be a list of variable names")
    return list(dict.fromkeys(value))


def _check_settings(arg: str, mapping: dict[str, str]) -> None:
    secret = [k for k in mapping if is_secret_name(k)]
    if secret:
        raise ValueError(f"{arg}: {', '.join(secret)} look like credentials, which never pass through the chat. "
                         "Migrate first, then use arcane_env_fill with kind=\"secrets\" on the target.")
    bad = [k for k, v in mapping.items() if value_line(k, v) is None]
    if bad:
        raise ValueError(f"{arg}: {', '.join(bad)} can't be stored in a .env (no line breaks, and not both a single "
                         "quote and one of $ \" \\)")


def known_globals(variables: list[Item], env: str) -> dict[str, str]:
    """Non-secret global variable values as ``env`` sees them: all-agents ones, overridden by ones scoped to it."""
    out: dict[str, str] = {}
    for scoped in (False, True):
        for v in variables:
            if v.get("isSecret") or not isinstance(v.get("value"), str) or bool(not v.get("allEnvironments")) != scoped:
                continue
            if scoped and env not in (v.get("environmentIds") or []):
                continue
            out[str(v.get("key"))] = v["value"]
    return out


def resolved(scope: dict[str, str], env_text: str) -> dict[str, str]:
    """What each variable resolves to for compose: ``scope`` (global variables) overridden by the project's ``.env``,
    with ``${NAME}`` references between them filled in. A reference nothing resolves stays as it is, so the
    host-safety check that reads it still fails closed."""
    values = {**scope, **parse_env(env_text)}
    for _ in range(4):  # a few levels of A -> B -> C is plenty; a cycle stays unresolved
        changed = False
        for key, value in values.items():
            new = _REF.sub(lambda m: values[m.group(1)] if m.group(1) in values and m.group(1) != key
                           and "$" not in values[m.group(1)] else m.group(0), value)
            if new != value:
                values[key], changed = new, True
        if not changed:
            break
    return values


def _inner(data: Any) -> Item:
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        return data["data"]
    return data if isinstance(data, dict) else {}


class ProjectMigrate:
    def __init__(self, runner: CliRunner, editor: ComposeEditor, env_tools: EnvTools, sequence: UpdateSequence,
                 audit: AuditLog, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.runner = runner
        self.editor = editor
        self.env_tools = env_tools
        self.sequence = sequence
        self.audit = audit
        self.settings = runner.settings
        self.sleep = sleep
        self.clock = clock

    # -- reading ------------------------------------------------------------------------------------------

    def _raw(self, args: list[str], timeout: int | None = None) -> tuple[int | None, Any, str]:
        """A global command (no root ``--agent``): exit code, parsed JSON (unwrapped) and a cleaned error."""
        argv = self.runner.base_argv() + args + ["--json"]
        code, stdout, stderr, _ = self.runner.exec(argv, timeout or self.settings.default_timeout_s)
        parsed, data = parse_json(stdout)
        payload = (data.get("data", data) if isinstance(data, dict) else data) if parsed else None
        return code, payload, clean_error(self.runner.redactor.text(stderr))

    def _variables(self) -> list[Item]:
        """Every global variable, secret ones included (Arcane never returns their values).

        Read from the API: since arcane-cli 3.4 `variables list` leaves secrets out, and `secrets list` fails on
        servers older than 3.4."""
        try:
            return self._api_rows("/api/variables")
        except httpx.HTTPStatusError as exc:
            raise LookupError(f"could not list Arcane's global variables (HTTP {exc.response.status_code})") from None
        except (httpx.HTTPError, ValueError) as exc:
            raise LookupError(f"could not list Arcane's global variables ({type(exc).__name__})") from None

    def _provider_keys(self, dst: str) -> set[str]:
        """Names of the secrets that external providers (Arcane v3.4) supply to ``dst``. Only used for warnings, so
        a server without providers, or a key that may not read them, counts as none."""
        try:
            rows = self._api_rows("/api/variables/providers")
        except (httpx.HTTPError, ValueError):
            return set()
        return {str(k) for p in rows if p.get("enabled") and (
                    p.get("allEnvironments") or dst in (p.get("environmentIds") or []))
                for k in p.get("lastKeys") or []}

    def _api_rows(self, path: str) -> list[Item]:
        body = self.editor.api.get_private(path)
        data = body.get("data") if isinstance(body, dict) else body
        if not isinstance(data, list):
            raise ValueError(f"unexpected answer from {path}")
        return [v for v in data if isinstance(v, dict)]

    def _project_names(self, env: str) -> set[str]:
        res = self.runner.run(["projects", "list", "--all"], env_id=env, compact=False)
        data = res.get("data")
        rows = data.get("data") if isinstance(data, dict) else data
        if not res.get("ok") or not isinstance(rows, list):
            raise LookupError(res.get("error") or "could not list projects on the target agent")
        return {str(p.get("name") or "").lower() for p in rows if isinstance(p, dict)}

    # -- planning -----------------------------------------------------------------------------------------

    def _items(self, projects: Any, env_set: dict[str, str], env_unset: list[str],
               compose_replace: dict[str, str]) -> list[Item]:
        if not isinstance(projects, list) or not projects:
            raise ValueError("projects must be a non-empty list of project names (or {project, name?, env_set?, "
                             "env_unset?, compose_replace?} objects)")
        if len(projects) > MAX_PROJECTS:
            raise ValueError(f"at most {MAX_PROJECTS} projects per call")
        out = []
        for raw in projects:
            spec = {"project": raw} if isinstance(raw, str) else raw
            if not isinstance(spec, dict) or not isinstance(spec.get("project"), str) or set(spec) - _ITEM_KEYS:
                raise ValueError("each project is a name or an object with project and optionally name, env_set, "
                                 "env_unset, compose_replace")
            own_set = _str_map(f"{spec['project']}.env_set", spec.get("env_set"), keys_are_vars=True)
            own_unset = _name_list(f"{spec['project']}.env_unset", spec.get("env_unset"))
            sets = {**env_set, **own_set}
            unsets = [k for k in dict.fromkeys(env_unset + own_unset) if k not in own_set]
            _check_settings(f"{spec['project']}.env_set", own_set)
            both = sorted(set(sets) & set(unsets))
            if both:
                raise ValueError(f"{spec['project']}: {', '.join(both)} are both set and unset")
            item = {"project": spec["project"].strip(), "name": spec.get("name"), "env_set": sets,
                    "env_unset": unsets, "compose_replace": {**compose_replace, **_str_map(
                        f"{spec['project']}.compose_replace", spec.get("compose_replace"), keys_are_vars=False)}}
            if item["name"] is not None and (not isinstance(item["name"], str) or not _PROJECT.match(item["name"])):
                raise ValueError(f"{spec['project']}.name must be a compose project name (lowercase letters, "
                                 "digits, '_', '-')")
            out.append(item)
        return out

    def plan(self, projects: Any, to: Any, mode: str = "move", volumes: bool | None = None,
             env_set: Any = None, env_unset: Any = None, compose_replace: Any = None, global_vars: Any = None,
             env_id: str | None = None) -> Item:
        """What would happen, per project (names, counts, caller-supplied values; never a stored value)."""
        if effective_readonly(self.settings):
            return {"ok": False, "blocked": True,
                    "error": f"This server is read-only ({readonly_cause(self.settings)})."}
        try:
            if self.runner.generation.major < 3:
                raise ValueError("Moving projects between agents needs Arcane v3.1 or newer.")
            if mode not in MODES:
                raise ValueError('mode must be "copy" or "move"')
            if volumes is not None and not isinstance(volumes, bool):
                raise ValueError("volumes must be true, false or left out")
            if not isinstance(to, str) or not to.strip():
                raise ValueError("to must be the target agent's id or name")
            common_set = _str_map("env_set", env_set, keys_are_vars=True)
            _check_settings("env_set", common_set)
            globals_ = _str_map("global_vars", global_vars, keys_are_vars=True)
            _check_settings("global_vars", globals_)
            items = self._items(projects, common_set, _name_list("env_unset", env_unset),
                                _str_map("compose_replace", compose_replace, keys_are_vars=False))
            src = self.runner.resolve_env(env_id)
            dst = self.runner.resolve_env(to.strip())
            if src == dst:
                raise ValueError("to is the same agent as env_id: pick another target")
            variables = self._variables()
            taken = self._project_names(dst)
        except (ValueError, LookupError, CompatError) as exc:
            return {"ok": False, "error": str(exc)}

        on_target = {str(v.get("key")) for v in variables
                     if v.get("allEnvironments") or dst in (v.get("environmentIds") or [])}
        on_target |= self._provider_keys(dst)
        # What ${VAR} resolves to on each side, for the host-safety check: the source as the project runs now,
        # the target with the new global variables. Secret globals stay unknown (the check then fails closed).
        scope = {"source": known_globals(variables, src), "target": {**known_globals(variables, dst), **globals_}}
        global_plan, refused = self._plan_globals(globals_, variables, dst)
        secrets: list[str] = []
        planned: list[Item] = []
        names_seen: set[str] = set()
        for item in items:
            row, item_secrets = self._plan_item(item, src, dst, taken, names_seen, on_target | set(globals_), scope)
            secrets += item_secrets
            if row.get("refused"):
                refused.append({"project": item["project"], "reason": row["refused"]})
            else:
                planned.append(row)
        out = {"ok": not refused, "mode": mode, "env_id": src, "target_env_id": dst,
               "volumes": volumes if volumes is not None else mode == "move",
               "global_vars": global_plan, "plan": [self._public(r) for r in planned], "refused": refused,
               "_items": planned, "_secrets": sorted(set(secrets))}
        return out

    def _plan_globals(self, wanted: dict[str, str], variables: list[Item], dst: str) -> tuple[list[Item], list[Item]]:
        plan, refused = [], []
        for key, value in wanted.items():
            scoped = [v for v in variables if v.get("key") == key and not v.get("allEnvironments")
                      and dst in (v.get("environmentIds") or [])]
            everywhere = any(v.get("key") == key and v.get("allEnvironments") for v in variables)
            if scoped:
                v = scoped[0]
                if not v.get("isSecret") and v.get("value") == value and not v.get("injectIntoContainers"):
                    plan.append({"key": key, "value": value, "action": "unchanged"})
                else:
                    refused.append({"global_var": key, "reason": "a global variable with this name is already set "
                                                                 "for the target agent; change it in the Arcane UI "
                                                                 "(or with variables update) or leave it out"})
                continue
            plan.append({"key": key, "value": value, "action": "create",
                         **({"note": "overrides the all-agents variable of the same name on the target"}
                            if everywhere else {})})
        return plan, refused

    def _plan_item(self, item: Item, src: str, dst: str, taken: set[str], seen: set[str],
                   globals_on_target: set[str], scope: dict[str, dict[str, str]]) -> tuple[Item, list[str]]:
        try:
            project = self.runner.resolve_project(item["project"], src)
        except LookupError as exc:
            return {"refused": str(exc)}, []
        project_id, name = str(project["id"]), str(project.get("name") or item["project"])
        target = item["name"] or name
        if self.env_tools._is_self("project", name, src):
            return {"refused": "this is the MCP server's own project: move it from the Arcane UI"}, []
        if not _PROJECT.match(target):
            return {"refused": f"{target!r} is not a valid compose project name on the target; pass name"}, []
        if target.lower() in taken:
            return {"refused": f"the target agent already has a project named {target!r}; pass another name"}, []
        if target.lower() in seen:
            return {"refused": f"two projects would be called {target!r} on the target"}, []
        seen.add(target.lower())
        env_text, compose = self.editor._env_state(src, project_id)
        if env_text is None:
            return {"refused": "Arcane didn't return this project's .env, so it can't be checked after the move"}, []
        values, _ = read_env(env_text)
        secrets = sensitive(values.values(), public_tokens(name, target, item["env_set"], item["compose_replace"]))
        row: Item = {"project": name, "project_id": project_id, "target_name": target, "_item": item,
                     "_scope": scope}

        env_rows = []
        for key, value in item["env_set"].items():
            state = "added" if key not in values else "unchanged" if values[key] == value else "changed"
            env_rows.append({"key": key, "value": value, "action": state})
        unset_rows = [{"key": k, "action": "removed" if k in values else "not set"} for k in item["env_unset"]]
        row["env"] = {"set": env_rows, "unset": unset_rows}

        new_compose, counts = replace_all(compose, item["compose_replace"])
        row["compose"] = {"replacements": counts}
        warnings = [f"compose_replace {c['from']!r} isn't in the compose file" for c in counts if not c["count"]]
        new_env = edit_env(env_text, {k: value_line(k, v) or "" for k, v in item["env_set"].items()},
                           set(item["env_unset"]))
        problem = self._compose_problem(compose, new_compose, env_text, new_env, scope)
        if problem:
            return {"refused": problem}, secrets
        if new_compose != compose:
            row["compose"]["diff"] = self._diff(compose, new_compose, name, secrets)
        new_values, _ = read_env(new_env)
        refs = {m.group(1) for m in _BARE_REF.finditer(new_compose.replace("$$", ""))}
        refs |= {r for k in item["env_set"] for r in _REF.findall(item["env_set"][k])}
        unresolved = sorted(r for r in refs if r not in new_values and r not in globals_on_target)
        if unresolved:
            warnings.append("empty on the target unless something sets them: " + ", ".join(unresolved))
        if warnings:
            row["warnings"] = warnings
        row["_changes"] = bool(item["env_set"] or item["env_unset"] or new_compose != compose)
        return row, secrets

    @staticmethod
    def _compose_problem(old: str, new: str, old_env: str, new_env: str,
                         scope: dict[str, dict[str, str]]) -> str | None:
        """Why the project may not run on the target as edited: invalid YAML, or host-level settings it would gain
        there (an edited mount, or a ${VAR} that a new value or global variable now points somewhere dangerous)."""
        try:
            doc = yaml.safe_load(new)
        except yaml.YAMLError as exc:
            return f"the compose file isn't valid YAML after compose_replace: {str(exc).splitlines()[0]}"
        if not isinstance(doc, dict) or not isinstance(doc.get("services"), dict):
            return "the compose file has no services section after compose_replace"
        try:
            before = set(hostsafety.compose_risks(yaml.safe_load(old), resolved(scope["source"], old_env)))
        except yaml.YAMLError:
            before = set()
        added = [r for r in hostsafety.compose_risks(doc, resolved(scope["target"], new_env))
                 if r not in before]
        if not added:
            return None
        hint = (" Pass the variable in global_vars or env_set so its value can be checked."
                if any("can't check" in r for r in added) else "")
        return ("on the target this would give a container control of the Docker host, which can't be approved "
                "through MCP: " + "; ".join(added) + "." + hint)

    def _diff(self, old: str, new: str, name: str, secrets: list[str]) -> str:
        diff = "\n".join(difflib.unified_diff(old.splitlines(), new.splitlines(), f"{name} (now)",
                                              f"{name} (on the target)", lineterm="", n=0))
        diff = Redactor(self.settings.secrets() + secrets).text(self.runner.redactor.text(diff))
        return diff if len(diff) <= MAX_DIFF_CHARS else diff[:MAX_DIFF_CHARS] + "\n… diff truncated"

    @staticmethod
    def _public(row: Item) -> Item:
        return {k: v for k, v in row.items() if not k.startswith("_") and k != "project_id"}

    # -- running ------------------------------------------------------------------------------------------

    def run(self, projects: Any, to: Any, mode: str = "move", volumes: bool | None = None, start: bool = True,
            env_set: Any = None, env_unset: Any = None, compose_replace: Any = None, global_vars: Any = None,
            env_id: str | None = None, confirm: bool = False) -> Item:
        planned = self.plan(projects, to, mode, volumes, env_set, env_unset, compose_replace, global_vars, env_id)
        items = planned.pop("_items", [])
        secrets = planned.pop("_secrets", [])
        names = [i["project"] for i in items]
        audit = {"tool": "arcane_project_migrate", "mode": mode, "env_id": planned.get("env_id"),
                 "target_env_id": planned.get("target_env_id"), "projects": names, "confirm": confirm}
        if not planned.get("ok"):
            self.env_tools._record(secrets, **audit, outcome="rejected",
                                   reason=planned.get("error") or "refused items")
            return self.env_tools._result({**planned, "message": planned.get("error") or
                                           "Nothing was moved: fix or remove the refused items and call again."},
                                          secrets)
        if not confirm:
            self.env_tools._record(secrets, **audit, outcome="needs_confirmation")
            downtime = ("The source of each project is stopped once its copy succeeds, so each app is down until "
                        "its target is up." if mode == "move" else
                        "Each source keeps running; the copies run alongside it.")
            return self.env_tools._result({
                **planned, "ok": False, "needs_confirmation": True, "start": start,
                "reason": f"{mode.capitalize()}s {len(items)} project(s) to another agent. {downtime}",
                "message": "Nothing was moved. Show the user this plan and call again with confirm=true only after "
                           "they approve it."}, secrets)

        src, dst = planned["env_id"], planned["target_env_id"]
        results: list[Item] = []
        stopped: Item | None = None
        with tasks_mod.background_job(f"project {mode} ({len(items)} projects)"):
            globals_result = self._apply_globals(planned["global_vars"], dst)
            if not globals_result["ok"]:
                stopped = {"step": "global_vars", "reason": globals_result["error"]}
            else:
                for row in items:
                    if tasks_mod.cancel_requested():
                        stopped = {"project": row["project"], "reason": "cancelled"}
                        break
                    result = self._one(row, mode, planned["volumes"], start, src, dst, secrets)
                    results.append(result)
                    if result["status"] != "done":
                        stopped = {"project": row["project"], "reason": result["status"]}
                        break
        remaining = [r["project"] for r in items[len(results):]]
        out: Item = {"ok": stopped is None, "mode": mode, "env_id": src, "target_env_id": dst,
                     "global_vars": globals_result.get("applied", []), "results": results,
                     "counts": {"done": sum(1 for r in results if r["status"] == "done"),
                                "failed": sum(1 for r in results if r["status"] != "done"),
                                "not_run": len(remaining)}}
        if stopped:
            out["stopped"] = stopped
            out["not_run"] = remaining
            out["message"] = (f"Stopped at {stopped.get('project') or stopped.get('step')} ({stopped['reason']}); "
                              "the projects after it were not touched. Show the user the failure and ask how to "
                              "proceed.")
        self.env_tools._record(secrets, **audit, outcome="ok" if stopped is None else "stopped",
                               done=out["counts"]["done"])
        return self.env_tools._result(out, secrets)

    def _apply_globals(self, plan: list[Item], dst: str) -> Item:
        applied = []
        created = False
        for g in plan:
            if g["action"] != "create":
                applied.append({"key": g["key"], "action": g["action"]})
                continue
            code, _, err = self._raw(["variables", "create", "--key", g["key"], "--value", g["value"],
                                      "--agent", dst, "--yes"])
            if code != 0:
                return {"ok": False, "applied": applied,
                        "error": f"could not create global variable {g['key']}: {err or 'arcane-cli failed'}"}
            applied.append({"key": g["key"], "action": "created"})
            created = True
        if not created:
            return {"ok": True, "applied": applied}
        deadline = self.clock() + SYNC_TIMEOUT_S
        while True:
            code, data, err = self._raw(["variables", "sync", "--status"])
            rows = data if isinstance(data, list) else []
            mine = next((r for r in rows if isinstance(r, dict) and r.get("environmentId") == dst), None)
            status = (mine or {}).get("status")
            if status == "synced":
                return {"ok": True, "applied": applied}
            if status == "error":
                return {"ok": False, "applied": applied, "error": "Arcane couldn't sync the global variables to the "
                        f"target agent: {(mine or {}).get('error') or 'unknown error'}"}
            if self.clock() >= deadline or tasks_mod.cancel_requested():
                return {"ok": False, "applied": applied, "error": "the global variables weren't synced to the "
                        "target agent in time (is it online?); `variables sync --status` shows the state"}
            self.sleep(POLL_S)

    def _one(self, row: Item, mode: str, volumes: bool, start: bool, src: str, dst: str,
             secrets: list[str]) -> Item:
        item, name, target = row["_item"], row["project"], row["target_name"]
        out: Item = {"project": name, "target_name": target}
        args = ["projects", mode, row["project_id"], "--to", dst, "--name", target,
                f"--volumes={'true' if volumes else 'false'}", "--start=false"]
        res = self.runner.run(args, env_id=src, confirm=True)
        data = _inner(res.get("data"))
        if not res.get("ok") or res.get("needs_confirmation") or res.get("self_target"):
            checks = [{k: c.get(k) for k in ("code", "severity", "message") if c.get(k)}
                      for c in data.get("checks") or [] if isinstance(c, dict)]
            out.update(status="transfer refused", error=res.get("error") or res.get("message") or "transfer failed")
            if checks:
                out["checks"] = checks
            return out
        activity_id = data.get("activityId")
        out["activityId"] = activity_id
        transfer = self._wait_activity(str(activity_id or ""), src)
        out["transfer"] = transfer
        if transfer.get("status") != "success":
            out["status"] = "transfer timed out" if transfer.get("timed_out") else "transfer failed"
            return out
        if mode == "move":
            out["source"] = ("stopped, files and volumes kept; to roll back: arcane_run "
                             f"['projects', 'up', '{name}'] on env_id {src}")
        try:
            target_id = str(self.runner.resolve_project(target, dst)["id"])
        except LookupError as exc:
            out.update(status="target not found", error=str(exc))
            return out

        check = self._env_check(row["project_id"], src, target_id, dst)
        out["env_check"] = check
        if check.get("differ") or check.get("missing"):
            out.update(status="env mismatch", error="the target's .env doesn't match the source's (names above); "
                                                    "nothing was edited or started")
            return out

        if row["_changes"]:
            edited = self._edit(item, target_id, dst, row["_scope"])
            out["edits"] = edited
            if not edited["ok"]:
                out["status"] = "edit failed"
                return out
        if not start:
            out["status"] = "done"
            out["note"] = "left stopped on the target (start=false)"
            return out
        started = self.clock()
        up = self.runner.run(["projects", "up", target_id], env_id=dst)
        if not up.get("ok"):
            out.update(status="start failed", error=up.get("error") or "projects up failed")
            return self.sequence._with_failure_details(out, {"kind": "project", "name": target}, dst)
        health = self.sequence._wait_healthy({"kind": "project", "name": target}, dst, started)
        out["health"] = health
        if health["ok"]:
            out["status"] = "done"
            return out
        out["status"] = "not healthy before the timeout" if health.get("timed_out") else "unhealthy after start"
        return self.sequence._with_failure_details(out, {"kind": "project", "name": target}, dst,
                                                   health.get("container"))

    def _wait_activity(self, activity_id: str, env: str) -> Item:
        if not activity_id:
            return {"status": "unknown", "error": "arcane-cli didn't return an activity id"}
        deadline = self.clock() + TRANSFER_TIMEOUT_S
        last: Item = {}
        while True:
            res = self.runner.run(["activities", "get", activity_id], env_id=env, compact=False)
            data = _inner(res.get("data"))
            activity = data.get("activity") if isinstance(data.get("activity"), dict) else data
            last = {k: activity.get(k) for k in ("status", "step", "latestMessage", "error") if activity.get(k)}
            if last.get("status") in TERMINAL:
                return last
            if self.clock() >= deadline or tasks_mod.cancel_requested():
                return {**last, "timed_out": True}
            self.sleep(POLL_S)

    def _env_check(self, src_id: str, src: str, dst_id: str, dst: str) -> Item:
        src_text, _ = self.editor._env_state(src, src_id)
        dst_text, _ = self.editor._env_state(dst, dst_id)
        if src_text is None or dst_text is None:
            return {"checked": False, "note": "Arcane didn't return one of the .env files; compare in the Arcane UI"}
        a, _ = read_env(src_text)
        b, _ = read_env(dst_text)
        return {"checked": True, "same": sum(1 for k in a if k in b and a[k] == b[k]),
                "differ": sorted(k for k in a if k in b and a[k] != b[k]),
                "missing": sorted(k for k in a if k not in b)}

    def _edit(self, item: Item, target_id: str, dst: str, row_scope: dict[str, dict[str, str]]) -> Item:
        env_text, compose = self.editor._env_state(dst, target_id)
        if env_text is None:
            return {"ok": False, "error": "Arcane didn't return the target's .env"}
        lines = {k: value_line(k, v) or "" for k, v in item["env_set"].items()}
        new_env = edit_env(env_text, lines, set(item["env_unset"]))
        new_compose, counts = replace_all(compose, item["compose_replace"])
        problem = self._compose_problem(compose, new_compose, env_text, new_env, row_scope)
        if problem:
            return {"ok": False, "error": problem}
        files: dict[str, str] = {".env": new_env}
        args = ["projects", "update", target_id, "--env-file", "{.env}"]
        if new_compose != compose:
            files["compose.yaml"] = new_compose
            args += ["-f", "{compose.yaml}"]
        code, _, stderr, timed_out = self.env_tools._with_files("migrate-", files, args, dst)
        if code != 0 or timed_out:
            return {"ok": False, "error": self.env_tools._error(stderr, Redactor([]), "projects update failed")}
        after, _ = self.editor._env_state(dst, target_id)
        values, _ = read_env(after or "")
        expected, _ = read_env(new_env)
        wrong = sorted(k for k in set(item["env_set"]) | set(item["env_unset"])
                       if values.get(k) != expected.get(k))
        out: Item = {"ok": not wrong, "env_set": sorted(item["env_set"]), "env_unset": sorted(item["env_unset"]),
                     "compose_replacements": [{"from": c["from"], "count": c["count"]} for c in counts]}
        if wrong:
            out["error"] = "these .env names didn't read back as written: " + ", ".join(wrong)
        return out
