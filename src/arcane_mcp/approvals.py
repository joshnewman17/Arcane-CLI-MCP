"""Approval forms: the user, not the model, approves a write.

Without this, a write that the policy marks for confirmation returns ``needs_confirmation``, the model asks
the user in chat, and the model calls again with ``confirm=true``. Only the instructions stop a model (or a
prompt-injected log line it read) from setting ``confirm=true`` on its own.

With MCP elicitation (form mode), the server asks the user itself, in the host's own UI:

- ``confirm=false`` works as before: nothing changes and the preview (diff, plan, command) comes back, with a
  note that approval happens in a form.
- ``confirm=true`` no longer runs anything by itself. The server re-runs the preview and, if the change still
  needs approval, shows a form ("Run ``arcane projects destroy old-stack``?"). Only the user's accept in that
  form runs it. Deletes and destroys ask the user to type the target's name, the way GitHub asks for a
  repository's name.
- Policy blocks, read-only mode and the self-restart guard are decided before any form: a form is never a way
  to unblock something.

Both transports are handled. MCP 2026-07-28 is stateless: the tool returns an ``InputRequiredResult`` and the
client retries the call with the user's answer; the question's digest rides the ``request_state``, which the
SDK seals (AES-GCM, bound to the caller), so an answer only counts for the exact question the user saw. Older
protocol versions send ``elicitation/create`` mid-call over the session.

``APPROVAL_FORMS`` picks the behaviour:

- ``auto`` (default): a form where the client declares form elicitation, today's confirm flow elsewhere.
- ``required``: a form or nothing. A client without forms can preview but not apply confirm-marked changes.
- ``off``: today's confirm flow everywhere.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

import anyio.to_thread
from mcp_types import (
    ElicitRequest,
    ElicitRequestFormParams,
    ElicitRequestURLParams,
    ElicitResult,
    InputRequiredResult,
)
from mcp_types.version import is_version_at_least

from .audit import AuditLog

log = logging.getLogger(__name__)

MODES = ("auto", "required", "off")
INPUT_REQUIRED_VERSION = "2026-07-28"
MAX_MESSAGE_CHARS = 1200
MAX_LINE_CHARS = 240
STATE_VERSION = 1

# arcane_run verbs that remove something: the form asks for the target's name to be typed.
DELETE_VERBS = frozenset({"destroy", "delete", "remove", "rm"})

DECLINED = ("The user declined in the approval form, so nothing was changed. Don't ask again or retry unless "
            "they bring it up.")
FORM_NOTE = ("This client shows approval forms: when the user wants this, call again with the same arguments and "
             "confirm=true. A form then asks them, and it runs only if they approve it there (confirm=true alone "
             "never runs it).")
REQUIRED_NOTE = ("APPROVAL_FORMS=required and this client can't show approval forms, so this change can't be "
                 "approved from here. The user can make it in the Arcane web UI, or use a client that supports "
                 "MCP forms (elicitation).")

_CONTROL = re.compile(r"[\x00-\x1f\x7f​-‏‪-‮⁦-⁩]")


def clean(text: Any, limit: int = MAX_LINE_CHARS) -> str:
    """One display line: control and bidi characters removed, length capped."""
    s = _CONTROL.sub(" ", str(text)).strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


@dataclass
class Ask:
    """What an approval form shows: a question, a few fact lines and, for deletes, a name to type."""

    question: str
    lines: list[str] = field(default_factory=list)
    type_name: str | None = None

    def message(self) -> str:
        parts = [clean(self.question)] + [clean(line) for line in self.lines if line]
        if self.type_name:
            parts.append(f"To approve, type {clean(self.type_name)} below.")
        text = "\n".join(parts)
        return text if len(text) <= MAX_MESSAGE_CHARS else text[: MAX_MESSAGE_CHARS - 1] + "…"

    def schema(self) -> dict[str, Any]:
        if self.type_name:
            return {"type": "object", "properties": {"confirm_name": {
                "type": "string", "title": f"Type {clean(self.type_name, 120)} to approve",
                "description": "Must match exactly. Anything else cancels the change.", "maxLength": 200}},
                "required": ["confirm_name"]}
        return {"type": "object", "properties": {"approve": {
            "type": "boolean", "title": "Approve this change", "default": False,
            "description": "Tick to approve. Nothing runs unless this is ticked."}}, "required": ["approve"]}

    def approved(self, content: dict[str, Any] | None) -> bool:
        content = content or {}
        if self.type_name:
            typed = content.get("confirm_name")
            return isinstance(typed, str) and typed.strip() == self.type_name
        return content.get("approve") is True


def _elicitation(ctx: Any) -> Any:
    try:
        caps = ctx.client_capabilities
    except (AttributeError, ValueError, LookupError):
        return None
    return caps.elicitation if caps is not None else None


def form_supported(ctx: Any) -> bool:
    """True when the client declared form elicitation (a bare ``elicitation: {}`` counts, url-only doesn't)."""
    e = _elicitation(ctx)
    return e is not None and (e.form is not None or e.url is None)


def url_supported(ctx: Any) -> bool:
    e = _elicitation(ctx)
    return e is not None and e.url is not None


def _modern(ctx: Any) -> bool:
    try:
        version = ctx.protocol_version
    except (AttributeError, ValueError, LookupError):
        return False
    return bool(version) and is_version_at_least(version, INPUT_REQUIRED_VERSION)


def _digest(request: ElicitRequest) -> str:
    body = json.dumps(request.model_dump(mode="json", by_alias=True, exclude_none=True), sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()


def _state(ctx: Any) -> dict[str, Any]:
    try:
        raw = ctx.request_state
    except (AttributeError, ValueError, LookupError):
        return {}
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        return {}
    return data if isinstance(data, dict) and data.get("v") == STATE_VERSION else {}


class NoChannel(Exception):
    """The client declared elicitation but this connection can't carry a request to it."""


async def elicit(ctx: Any, key: str, request: ElicitRequest) -> ElicitResult | InputRequiredResult:
    """Ask the client once, over whichever transport the negotiated protocol uses.

    On 2026-07-28 this returns an ``InputRequiredResult`` on the first round and the client's ``ElicitResult``
    on the retry, but only if the retry answers exactly the question recorded in the sealed ``request_state``.
    On older versions it sends ``elicitation/create`` and waits for the answer.

    Raises:
        NoChannel: an older-protocol connection with no way to send a request to the client.
    """
    if _modern(ctx):
        q = _digest(request)
        answer = (ctx.input_responses or {}).get(key)
        if isinstance(answer, ElicitResult) and _state(ctx).get("asked", {}).get(key) == q:
            return answer
        return InputRequiredResult(input_requests={key: request},
                                   request_state=json.dumps({"v": STATE_VERSION, "asked": {key: q}}))
    session = ctx.session
    if not getattr(session, "can_send_request", True):
        raise NoChannel
    params = request.params
    try:
        if isinstance(params, ElicitRequestURLParams):
            return await session.elicit_url(message=params.message, url=params.url,
                                            elicitation_id=params.elicitation_id, related_request_id=ctx.request_id)
        return await session.elicit_form(message=params.message, requested_schema=params.requested_schema,
                                         related_request_id=ctx.request_id)
    except Exception as exc:  # noqa: BLE001 - NoBackChannelError and transport failures
        if type(exc).__name__ in ("NoBackChannelError",):
            raise NoChannel from exc
        raise


def form_request(message: str, schema: dict[str, Any]) -> ElicitRequest:
    return ElicitRequest(params=ElicitRequestFormParams(message=message, requested_schema=schema))


def url_request(message: str, url: str, elicitation_id: str) -> ElicitRequest:
    return ElicitRequest(params=ElicitRequestURLParams(message=message, url=url, elicitation_id=elicitation_id))


def needs_approval(result: dict[str, Any], allow_self: bool = False) -> bool:
    if not isinstance(result, dict):
        return False
    if result.get("needs_confirmation"):
        return True
    return bool(allow_self and result.get("self_target"))


Call = Callable[[bool], dict[str, Any]]
Describe = Callable[[dict[str, Any]], Ask]


class Approvals:
    def __init__(self, mode: str, audit: AuditLog) -> None:
        if mode not in MODES:
            raise ValueError(f"APPROVAL_FORMS must be one of {', '.join(MODES)}")
        self.mode = mode
        self.audit = audit

    def uses_forms(self, ctx: Any) -> bool:
        return self.mode != "off" and ctx is not None and form_supported(ctx)

    async def gate(self, ctx: Any, tool: str, confirm: bool, call: Call, describe: Describe,
                   allow_self: bool = False, run: Callable[[Callable[[], Any]], Awaitable[Any]] | None = None,
                   ) -> dict[str, Any] | InputRequiredResult:
        """Run a write tool's ``call(confirm)`` with its approval decided by a form where possible.

        ``call(False)`` must be a preview that changes nothing for anything that needs approval (it may run
        routine commands, which need none). ``describe`` turns that preview into the form's question.
        """
        async def invoke(flag: bool) -> dict[str, Any]:
            fn = lambda: call(flag)  # noqa: E731
            return await (run(fn) if run is not None else anyio.to_thread.run_sync(fn))

        if self.mode == "off" or ctx is None:
            return await invoke(confirm)
        if not form_supported(ctx):
            if self.mode == "auto":
                return await invoke(confirm)
            return self._required(await invoke(False), allow_self)

        preview = await invoke(False)
        if not needs_approval(preview, allow_self):
            return preview
        if not confirm:
            return {**preview, "approval": "form", "message": _join(preview.get("message"), FORM_NOTE)}

        ask = describe(preview)
        request = form_request(ask.message(), ask.schema())
        try:
            answer = await elicit(ctx, "approve", request)
        except NoChannel:
            if self.mode == "required":
                return self._required(preview, allow_self)
            log.info("%s: client declared forms but has no back-channel; using the confirm flow", tool)
            return await invoke(True)
        if isinstance(answer, InputRequiredResult):
            return answer
        if answer.action != "accept" or not ask.approved(answer.content):
            mismatch = answer.action == "accept" and ask.type_name is not None
            self.audit.record(tool=tool, action="approval", outcome="declined", form=answer.action,
                              name_mismatch=mismatch or None)
            out = {"ok": False, "declined": True, "approval": "form",
                   "message": (f"The name typed in the approval form didn't match {ask.type_name!r}, so nothing "
                               "was changed." if mismatch else DECLINED)}
            for k in ("command", "project", "container", "template", "env_id"):
                if k in preview:
                    out[k] = preview[k]
            return out
        self.audit.record(tool=tool, action="approval", outcome="approved", form="accept",
                          typed_name=bool(ask.type_name) or None)
        result = await invoke(True)
        if isinstance(result, dict):
            result = {**result, "approval": "form", "approved_in_form": True}
        return result

    def _required(self, preview: dict[str, Any], allow_self: bool) -> dict[str, Any]:
        if not needs_approval(preview, allow_self):
            return preview
        return {**preview, "approval": "unavailable", "message": _join(preview.get("message"), REQUIRED_NOTE)}


def _join(a: Any, b: str) -> str:
    return f"{a} {b}" if a else b


# -- describing previews ---------------------------------------------------------------------------------------

def _diff_stats(diff: Any) -> str | None:
    if not isinstance(diff, str) or not diff:
        return None
    added = sum(1 for line in diff.splitlines() if line.startswith("+") and not line.startswith("+++"))
    removed = sum(1 for line in diff.splitlines() if line.startswith("-") and not line.startswith("---"))
    return f"Changes: {added} line(s) added, {removed} removed (the full diff is in the chat)."


def _names(items: Any, limit: int = 12) -> str:
    items = [str(i) for i in items or [] if i is not None]
    shown = ", ".join(items[:limit])
    return shown + (f" and {len(items) - limit} more" if len(items) > limit else "")


def _env_line(preview: dict[str, Any]) -> str | None:
    return f"Environment: {preview['env_id']}" if preview.get("env_id") not in (None, "") else None


def delete_target(args: Any) -> str | None:
    """The name a delete in ``arcane_run`` args acts on (``projects destroy old-stack`` -> ``old-stack``)."""
    if not isinstance(args, list):
        return None
    words = [a for a in args if isinstance(a, str)]
    for i, word in enumerate(words[:3]):
        if word in DELETE_VERBS:
            for rest in words[i + 1:]:
                if not rest.startswith("-"):
                    return rest
            return None
    return None


def describe_run(args: Any, allow_self: bool) -> Describe:
    def describe(preview: dict[str, Any]) -> Ask:
        command = preview.get("command") or " ".join(str(a) for a in args or [])
        lines = [f"Command: {command}", _env_line(preview), preview.get("reason")]
        if allow_self and preview.get("self_target"):
            lines.append("This restarts the MCP server itself, so the call will drop while it restarts.")
        return Ask("Run this Arcane command?", lines, type_name=delete_target(args))
    return describe


def describe_tool(tool: str, **known: Any) -> Describe:
    """A form for one of the write tools, built from its preview's names and counts (never values)."""
    def describe(p: dict[str, Any]) -> Ask:
        project = p.get("project") or known.get("project")
        container = p.get("container") or known.get("container")
        lines: list[str | None] = []
        if tool == "arcane_project_compose":
            q = f"Replace the compose file of project {project}?"
            lines += [_diff_stats(p.get("diff")), "The project is not redeployed."]
        elif tool in ("arcane_project_create", "arcane_template_deploy"):
            q = f"Create project {project}" + (f" from template {known['template']}?" if known.get("template")
                                               else "?")
            lines += [f"Services: {_names(p.get('services'))}" if p.get("services") else None,
                      f"Left as CHANGE_ME: {_names(p.get('placeholders'))}" if p.get("placeholders") else None,
                      "It is created, not deployed."]
        elif tool == "arcane_template_save":
            label = p.get("name") or known.get("name") or known.get("template")
            q = f"Save template {label}?" if label else "Save this template?"
            lines += [f"Images: {_names(p.get('images'))}" if p.get("images") else None]
        elif tool == "arcane_container_edit":
            q = f"Edit container {container}?"
            lines += [_diff_stats(p.get("diff")), "It is recreated: it restarts and gets a new ID."]
        elif tool == "arcane_container_create":
            q = f"Create and start container {container}?"
            lines += [f"Image: {p.get('image')}" if p.get("image") else None]
        elif tool == "arcane_project_file":
            q = f"{'Create' if p.get('new_file') else 'Change'} {p.get('file')} in project {project}?"
            lines += [_diff_stats(p.get("diff")), "The project is not redeployed."]
        elif tool == "arcane_image_build":
            q = f"Build image {_names(p.get('tags'))}?"
            lines += [f"Base images: {_names(p.get('base_images'))}" if p.get("base_images") else None,
                      f"Context: {p.get('context')}" if p.get("context") else None]
        elif tool == "arcane_update_sequence":
            plan = [i for i in p.get("plan") or [] if isinstance(i, dict)]
            q = f"Update {len(plan)} item(s) one at a time, stopping at the first failure?"
            lines += [f"Order: {_names([i.get('name') for i in plan])}",
                      f"Databases / core infrastructure: {_names(p.get('risky'))}" if p.get("risky") else None,
                      "Back up databases before approving." if any(i.get("backup_first") for i in plan) else None]
        elif tool == "arcane_project_migrate":
            plan = [i for i in p.get("plan") or [] if isinstance(i, dict)]
            verb = "Move" if p.get("mode") == "move" else "Copy"
            q = f"{verb} {len(plan)} project(s) to {p.get('target_env_id')}, one at a time?"
            lines += [f"Order: {_names([i.get('project') for i in plan])}",
                      "Volume data is copied (each source is stopped while it is)." if p.get("volumes") else None,
                      "Each source is stopped once its copy succeeds." if p.get("mode") == "move" else None,
                      f"Global variables: {_names([g.get('key') for g in p.get('global_vars') or []])}"
                      if p.get("global_vars") else None,
                      f"Warnings: {sum(len(i.get('warnings') or []) for i in plan)}"
                      if any(i.get("warnings") for i in plan) else None]
        elif tool == "arcane_env_copy":
            q = "Copy these variables? Values are never shown."
            lines += [f"From: {p.get('source') or _endpoint(known.get('source'))}",
                      f"To: {p.get('target') or _endpoint(known.get('target'))}",
                      f"Added: {_names(p.get('added'))}" if p.get("added") else None,
                      f"Overwritten: {_names(p.get('overwritten'))}" if p.get("overwritten") else None]
        elif tool == "arcane_container_convert":
            q = f"Create project {project} from container {container}?"
            lines += ["It is created, not deployed, and the container is left running."]
        elif tool == "arcane_container_cutover":
            if known.get("rollback"):
                q = f"Roll back: stop project {project} and start container {container} again?"
            else:
                q = f"Switch over: stop container {container} and bring up project {project}?"
            lines += [f"Warning: {clean(w)}" for w in (p.get("warnings") or [])[:3]]
        elif tool == "arcane_patch_image":
            plan = [i for i in p.get("plan") or [] if isinstance(i, dict)]
            q = f"Patch {len(plan)} image(s) with Copacetic now?"
            lines += [f"Images: {_names([i.get('image') for i in plan])}",
                      f"Fixable CVEs: {p.get('would_fix')}" if p.get("would_fix") is not None else None,
                      ("One at a time, " + ("stopping at the first failure" if p.get("on_failure") == "stop"
                                            else "carrying on after failures")) if p.get("wait")
                      else "All at once, in parallel on the agent",
                      "Running containers are not touched; deployment follows the agent's After verification "
                      "setting.",
                      f"Warnings: {sum(len(i.get('warnings') or []) for i in plan)}"
                      if any(i.get("warnings") for i in plan) else None]
        elif tool == "arcane_patch_deployment":
            d = p.get("deployment") or {}
            q = f"{str(p.get('action') or '?').capitalize()} the patch deployment for {d.get('workload')}?"
            lines += [f"{d.get('previous')} -> {d.get('target')}", p.get("effect")]
        elif tool == "arcane_patch_settings":
            q = f"Change {len(p.get('diff') or [])} image patching setting(s)?"
            lines += [f"{c.get('key')}: {c.get('from')!r} -> {c.get('to')!r}" for c in (p.get("diff") or [])[:12]]
        elif tool == "arcane_env_fill":
            q = f"Write these values into project {project}'s .env?"
            lines += [f"{k} = {v}" for k, v in (p.get("values") or {}).items()][:20]
        else:
            q = "Approve this change?"
        lines.append(_env_line(p))
        type_name = container if tool == "arcane_container_cutover" and not known.get("rollback") else None
        return Ask(q, [line for line in lines if line], type_name=type_name)
    return describe


def _endpoint(spec: Any) -> str:
    if isinstance(spec, dict) and len(spec) == 1:
        kind, name = next(iter(spec.items()))
        return f"{kind} {name}"
    return "?"
