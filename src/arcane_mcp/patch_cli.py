"""arcane-cli's image patching commands (v3.6 and later), for the patch board and the patch tools.

``PatchCli.read`` runs a read-only command and returns its whole JSON, redacted but not shortened (``CliRunner.run``
shapes output for an agent, and the board needs every record). ``PatchCli.write`` runs one of the four commands that
change something, and nothing else:

=============================================================  ==============================================
Command                                                        Input
=============================================================  ==============================================
``images patch <sha256 id> --scan``                            none
``updater patches approve|reject|rollback <deployment id>``    none (``--force``: the tool already asked)
``settings update --file -``                                   stdin: a JSON object of patching keys only
``jobs schedules update --image-auto-patch-interval=<cron>``   none
=============================================================  ==============================================

Each write is checked against that list right before it runs; anything else raises ``WriteRefused`` and is audited as
rejected. Writes are refused in read-only mode (``caller.effective_readonly``) and audited with the caller. They always
name the agent, because arcane-cli without ``--agent`` acts on every agent. ``tasks/cancel`` never kills one: Arcane
may be recreating containers for that request. ``policy.py`` still blocks the settings and deployment commands for
``arcane_run``, which has none of the patch tools' checks.
"""

from __future__ import annotations

import json
import re
import time
from typing import Any

from . import patching, policy
from .caller import effective_readonly, readonly_cause
from .cli import CliRunner, clean_error, parse_json
from .writer import WriteRefused

Item = dict[str, Any]

IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
DEPLOYMENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
SCHEDULE_FLAG = "--image-auto-patch-interval="
NEEDS_V3 = "image patching needs Arcane v3.4 or newer"
_HTTP_STATUS = re.compile(r"\bstatus (\d{3})\b")


class PatchCliError(Exception):
    """A read failed. ``status`` is Arcane's HTTP status when arcane-cli reported one."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def http_status(text: str) -> int | None:
    m = _HTTP_STATUS.search(text)
    return int(m.group(1)) if m else None


def rows(data: Any) -> list[Item]:
    """The records of a list command. arcane-cli prints Arcane's paged lists whole (``{"data": [...]}``) but
    `updater patches list` as the bare list."""
    if isinstance(data, dict):
        data = data.get("data")
    return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []


def _settings_input(body: Any) -> bool:
    return (isinstance(body, dict) and bool(body) and set(body) <= patching.SETTING_KEYS - {patching.SCHEDULE_KEY}
            and all(isinstance(v, str) and len(v) <= 4096 for v in body.values()))


def check_write(args: list[str], body: Any = None) -> None:
    """Raise ``WriteRefused`` unless this is exactly one of the four writes. Pure: also used in the tests."""
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise WriteRefused("args must be a list of strings")
    if args == ["settings", "update", "--file", "-"]:
        if not _settings_input(body):
            raise WriteRefused("settings update: only image patching keys may be sent")
        return
    if body is not None:
        raise WriteRefused("only settings update takes input")
    match args:
        case ["images", "patch", image, "--scan"] if IMAGE_ID.fullmatch(image):
            return
        case ["updater", "patches", action, deployment, "--force"] if (
                action in patching.DEPLOYMENT_ACTIONS and DEPLOYMENT_ID.fullmatch(deployment)):
            return
        case ["jobs", "schedules", "update", flag] if (
                flag.startswith(SCHEDULE_FLAG) and flag.isprintable() and 0 < len(flag) - len(SCHEDULE_FLAG) <= 256):
            return
    raise WriteRefused(f"`{' '.join(args[:3])}` is not one of the patching commands this server runs")


class PatchCli:
    def __init__(self, runner: CliRunner) -> None:
        self.runner = runner
        self.settings = runner.settings
        self.redactor = runner.redactor
        self.audit = runner.audit

    def _argv(self, args: list[str], env: str) -> list[str]:
        return [*args, *self.runner.env_args(env), "--json"]

    def _supported(self) -> bool:
        return self.runner.generation.major >= 3

    def _error(self, code: int | None, stdout: str, stderr: str) -> str:
        text = self.redactor.text(stderr)
        return clean_error(text) or text.strip()[-500:] or f"arcane-cli exited with code {code} and no message"

    def read(self, args: list[str], env: str) -> Any:
        """The command's full JSON, redacted. Raises ``PatchCliError``."""
        if policy.evaluate(args, confirm=False, readonly=True).decision is not policy.Decision.ALLOW:
            raise AssertionError(f"only read-only commands may be read, not {args!r}")
        if not self._supported():
            raise PatchCliError(NEEDS_V3)
        timeout = self.settings.default_timeout_s
        code, stdout, stderr, timed_out = self.runner.exec(self.runner.base_argv() + self._argv(args, env), timeout)
        if timed_out:
            raise PatchCliError(f"timed out after {timeout}s")
        if code != 0:
            message = self._error(code, stdout, stderr)
            raise PatchCliError(message, http_status(message))
        parsed, data = parse_json(stdout)
        if not parsed:
            raise PatchCliError("arcane-cli did not answer with JSON")
        return self.redactor.obj(data)

    def write(self, tool: str, args: list[str], env: str, body: dict[str, str] | None = None,
              long: bool = False) -> Item:
        """Run one allowed write. ``{ok, data?, error?, status?, timed_out?}``; raises ``WriteRefused`` only."""
        started = time.monotonic()
        record: Item = {"tool": tool, "argv": list(args), "env_id": env}
        if isinstance(body, dict):
            record["keys"] = sorted(body)
        try:
            if effective_readonly(self.settings):
                raise WriteRefused(f"This server is read-only ({readonly_cause(self.settings)}).")
            check_write(args, body)
            if not self._supported():
                raise WriteRefused(NEEDS_V3)
        except WriteRefused as exc:
            self.audit.record(**record, outcome="rejected", reason=str(exc))
            raise
        argv = self._argv(args, env)
        record["argv"] = argv
        timeout = self.settings.long_timeout_s if long else self.settings.default_timeout_s
        code, stdout, stderr, timed_out = self.runner.exec(
            self.runner.base_argv() + argv, timeout, stdin=None if body is None else json.dumps(body),
            cancellable=False)
        out: Item = {"ok": code == 0 and not timed_out}
        if timed_out:
            out["timed_out"] = True
            out["error"] = (f"No answer after {timeout}s. Arcane may still be working on it: check "
                            "arcane_check what=patching before trying again.")
        elif not out["ok"]:
            out["error"] = self._error(code, stdout, stderr)
            status = http_status(out["error"])
            if status:
                out["status"] = status
        else:
            parsed, data = parse_json(stdout)
            if parsed:
                data = self.redactor.obj(data)
                out["data"] = data.get("data", data) if isinstance(data, dict) else data
        self.audit.record(**record, outcome="ok" if out["ok"] else "error", exit_code=code,
                          duration_ms=int((time.monotonic() - started) * 1000), timeout_s=timeout)
        return out

    # -- the writes ----------------------------------------------------------------------------------------

    def patch_image(self, env: str, image_id: str) -> Item:
        """Patch from the image's last scan. Arcane works in the background and answers with the patch record."""
        return self.write("arcane_patch_image", ["images", "patch", image_id, "--scan"], env)

    def decide_deployment(self, env: str, deployment_id: str, action: str) -> Item:
        """Approve and rollback recreate containers before Arcane answers."""
        return self.write("arcane_patch_deployment", ["updater", "patches", action, deployment_id, "--force"], env,
                          long=True)

    def update_settings(self, env: str, values: dict[str, str]) -> Item:
        """One request for every key, so both "After verification" flags change together."""
        return self.write("arcane_patch_settings", ["settings", "update", "--file", "-"], env, body=dict(values))

    def update_schedule(self, env: str, cron: str) -> Item:
        """When the auto-patch job runs. Arcane 3.5 only takes job schedules here, not with the other settings."""
        return self.write("arcane_patch_settings", ["jobs", "schedules", "update", SCHEDULE_FLAG + cron], env)
