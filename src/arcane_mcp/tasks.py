"""MCP tasks (``io.modelcontextprotocol/tasks``): run long arcane-cli jobs in the background.

A long call (a redeploy, an image build, a vulnerability scan) used to hold one HTTP request open until
arcane-cli finished. Behind a Cloudflare tunnel, a response that sends nothing for about 100 seconds is cut,
so the agent saw a timeout while the job carried on in Arcane. With this extension a client that declared
support gets a task id instead and polls ``tasks/get`` until the job is done.

How a call becomes a task (the "commit point"):

* The interceptor runs the tool handler as usual, in the background, and waits.
* The handler does every check it always does (policy, read-only mode, ``needs_confirmation``, the self-target
  guard, argument validation). Only when it is about to start the long subprocess does it enter
  ``background_job()``. That creates the task record and releases the waiting request with it.
* If the handler returns before that point (rejected, blocked, waiting for confirmation, or simply a fast
  command), its result goes back inline, exactly as without tasks. So a task never exists for a write the
  user hasn't approved, and anything that asks the user first (``needs_confirmation`` now, an approval form
  later) is answered before the task starts.

Clients that didn't declare the extension, and pre-2026 protocol versions, always get the synchronous path.
Task ids are bound to the verified caller (the Cloudflare Access email when there is one); any other caller
gets "unknown task". Results are the tool's own result (already redacted and size-capped) and expire after
``TASKS_TTL_S``.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hmac
import json
import logging
import os
import secrets
import sqlite3
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
from mcp.server.extension import Extension, MethodBinding
from mcp.shared.exceptions import MCPError
from mcp_types import CallToolRequestParams, RequestParams
from mcp_types.jsonrpc import INTERNAL_ERROR, INVALID_PARAMS
from mcp_types.version import MODERN_PROTOCOL_VERSIONS
from pydantic import BaseModel, Field

from .audit import AuditLog

log = logging.getLogger(__name__)

EXTENSION_ID = "io.modelcontextprotocol/tasks"
# Tools whose handlers can reach a background job. Every other tool keeps the plain path.
TASK_TOOLS = frozenset({"arcane_run", "arcane_image_build", "arcane_update_sequence",
                        "arcane_project_migrate", "arcane_patch_image", "arcane_patch_deployment"})
POLL_INTERVAL_MS = 5000
MAX_RUNNING = 4
TERMINAL = frozenset({"completed", "failed", "cancelled"})
KILL_GRACE_S = 10

CANCELLED_MESSAGE = ("Cancelled: arcane-cli was stopped. Arcane may still finish work it had already started on "
                     "its side; check `activities list` before retrying.")
RESTARTED_MESSAGE = ("The MCP server restarted while this job was running (for example, it redeployed itself), "
                     "so its result was lost. Arcane may still have finished it; check `activities list`.")
LOST_MESSAGE = "The background job ended without a result."

_GATE: contextvars.ContextVar[Gate | None] = contextvars.ContextVar("arcane_mcp_task_gate", default=None)


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _elapsed(seconds: float) -> str:
    seconds = int(seconds)
    return f"{seconds // 60}m {seconds % 60:02d}s" if seconds >= 60 else f"{seconds}s"


# -- store -----------------------------------------------------------------------------------------


@dataclass
class TaskRecord:
    task_id: str
    owner: str
    tool: str
    label: str
    status: str
    created: float
    updated: float
    ttl_s: int
    message: str | None = None
    result: dict[str, Any] | None = None
    error: dict[str, Any] | None = None

    def wire(self, now: float | None = None) -> dict[str, Any]:
        """The flat ``Task`` shape, with ``result``/``error`` for finished tasks."""
        message = self.message
        if self.status == "working" and message is None:
            message = f"Running {self.label} ({_elapsed((now or time.time()) - self.created)} so far)"
        out: dict[str, Any] = {
            "taskId": self.task_id,
            "status": self.status,
            "createdAt": _iso(self.created),
            "lastUpdatedAt": _iso(self.updated),
            "ttlMs": self.ttl_s * 1000,
            "pollIntervalMs": POLL_INTERVAL_MS,
        }
        if message:
            out["statusMessage"] = message
        if self.status == "completed" and self.result is not None:
            out["result"] = self.result
        if self.status == "failed" and self.error is not None:
            out["error"] = self.error
        return out


_SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY, owner TEXT NOT NULL, tool TEXT NOT NULL, label TEXT NOT NULL,
    status TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL, ttl_s INTEGER NOT NULL,
    message TEXT, result TEXT, error TEXT
)
"""


class TaskStore:
    """Task records in a small SQLite file under the state dir (in memory if that isn't writable).

    A record is committed before the task id is returned, so a task always exists by the time the client
    hears of it. Records left ``working`` by a previous process (the server restarted mid-job) are marked
    failed at startup, so a poll gets an answer instead of hanging.
    """

    def __init__(self, path: Path | None, ttl_s: int, clock: Callable[[], float] = time.time) -> None:
        self.ttl_s = ttl_s
        self.clock = clock
        self._lock = threading.Lock()
        self._db = self._open(path)
        with self._lock, self._db:
            self._db.execute(_SCHEMA)
            now = self.clock()
            self._db.execute(
                "UPDATE tasks SET status='failed', updated=?, message=?, error=? WHERE status='working'",
                (now, RESTARTED_MESSAGE, json.dumps({"code": INTERNAL_ERROR, "message": RESTARTED_MESSAGE})))

    @staticmethod
    def _open(path: Path | None) -> sqlite3.Connection:
        if path is not None:
            try:
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)  # results can hold command output
                os.close(fd)
                return sqlite3.connect(path, check_same_thread=False, isolation_level=None)
            except (OSError, sqlite3.Error) as exc:
                log.warning("task store at %s unavailable (%s); keeping tasks in memory", path, exc)
        return sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)

    def _row(self, row: tuple[Any, ...]) -> TaskRecord:
        (task_id, owner, tool, label, status, created, updated, ttl_s, message, result, error) = row
        return TaskRecord(task_id, owner, tool, label, status, created, updated, ttl_s, message,
                          json.loads(result) if result else None, json.loads(error) if error else None)

    def _purge(self, now: float) -> None:
        self._db.execute("DELETE FROM tasks WHERE status IN ('completed','failed','cancelled') "
                         "AND created + ttl_s < ?", (now,))

    def create(self, owner: str, tool: str, label: str) -> TaskRecord:
        now = self.clock()
        record = TaskRecord("arc-" + secrets.token_urlsafe(24), owner, tool, label, "working", now, now,
                            self.ttl_s)
        with self._lock:
            self._purge(now)
            self._db.execute("INSERT INTO tasks VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                             (record.task_id, owner, tool, label, "working", now, now, self.ttl_s,
                              None, None, None))
        return record

    def running(self) -> int:
        with self._lock:
            return self._db.execute("SELECT COUNT(*) FROM tasks WHERE status='working'").fetchone()[0]

    def get(self, task_id: str, owner: str) -> TaskRecord | None:
        now = self.clock()
        with self._lock:
            self._purge(now)
            row = self._db.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            return None
        record = self._row(row)
        # Constant-time compare; a task that belongs to someone else reads as unknown.
        return record if hmac.compare_digest(record.owner.encode(), owner.encode()) else None

    def finish(self, task_id: str, status: str, *, message: str | None = None,
               result: dict[str, Any] | None = None, error: dict[str, Any] | None = None) -> bool:
        """Move a working task to a terminal status. A task that already ended (cancelled) stays as it is."""
        with self._lock:
            cur = self._db.execute(
                "UPDATE tasks SET status=?, updated=?, message=?, result=?, error=? "
                "WHERE task_id=? AND status='working'",
                (status, self.clock(), message, json.dumps(result) if result is not None else None,
                 json.dumps(error) if error is not None else None, task_id))
            return cur.rowcount == 1


# -- the commit point ------------------------------------------------------------------------------


@dataclass
class Gate:
    """One intercepted call. Lives in a context variable, so the tool's worker thread sees it."""

    store: TaskStore
    owner: str
    tool: str
    loop: asyncio.AbstractEventLoop
    started: asyncio.Event = field(default_factory=asyncio.Event)
    record: TaskRecord | None = None
    in_job: bool = False
    abandoned: bool = False
    cancel_requested: threading.Event = field(default_factory=threading.Event)
    proc: subprocess.Popen[str] | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def start(self, label: str) -> bool:
        """Create the task (called from the tool's thread). False keeps the call synchronous."""
        with self._lock:
            if self.abandoned or self.record is not None:
                return False
            if self.store.running() >= MAX_RUNNING:
                log.info("%d background jobs already running; %s runs synchronously", MAX_RUNNING, self.tool)
                return False
            self.record = self.store.create(self.owner, self.tool, label)
        self.loop.call_soon_threadsafe(self.started.set)
        return True

    def attach(self, proc: subprocess.Popen[str]) -> None:
        self.proc = proc

    def cancel(self) -> None:
        self.cancel_requested.set()
        proc = self.proc
        if proc is not None and proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.terminate()


@contextlib.contextmanager
def background_job(label: str) -> Iterator[None]:
    """Mark the start of a long subprocess. Inside an intercepted call, the task is created here.

    Call it only after every check that can refuse the call has passed. Outside an intercepted call (no
    tasks support, stdio, tests) it does nothing.
    """
    gate = _GATE.get()
    if gate is None or not gate.start(label):
        yield
        return
    gate.in_job = True
    try:
        yield
    finally:
        gate.in_job = False


def current_job() -> Gate | None:
    """The gate of the background job the calling thread is running, if any (see ``CliRunner.exec``)."""
    gate = _GATE.get()
    return gate if gate is not None and gate.in_job else None


def cancel_requested() -> bool:
    """True when ``tasks/cancel`` was called for the background job the calling thread is running."""
    gate = current_job()
    return gate is not None and gate.cancel_requested.is_set()


def run_cancellable(argv: list[str], timeout: int, env: dict[str, str],
                    gate: Gate) -> tuple[int | None, str, str, bool]:
    """``subprocess.run`` with the same return shape, but stoppable through ``tasks/cancel``."""
    if gate.cancel_requested.is_set():
        return None, "", "cancelled before arcane-cli started", False
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env=env)
    gate.attach(proc)
    deadline = time.monotonic() + timeout
    while True:
        try:
            out, err = proc.communicate(timeout=0.5)
            return proc.returncode, out or "", err or "", False
        except subprocess.TimeoutExpired:
            pass
        if gate.cancel_requested.is_set():
            with contextlib.suppress(OSError):
                proc.terminate()
            try:
                out, err = proc.communicate(timeout=KILL_GRACE_S)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate()
            return proc.returncode, out or "", err or "", False
        if time.monotonic() >= deadline:
            proc.kill()
            out, err = proc.communicate()
            return None, out or "", err or "", True


# -- the extension ---------------------------------------------------------------------------------


class TaskIdParams(RequestParams):
    task_id: str = Field(alias="taskId", min_length=1, max_length=128)


class TaskUpdateParams(TaskIdParams):
    input_responses: dict[str, Any] | None = Field(default=None, alias="inputResponses")


def _dump(result: HandlerResult) -> dict[str, Any]:
    if isinstance(result, BaseModel):
        data = result.model_dump(by_alias=True, mode="json", exclude_none=True)
    else:
        data = dict(result or {})
    data.setdefault("resultType", "complete")
    return data


def client_declared(ctx: ServerRequestContext[Any, Any]) -> bool:
    if ctx.protocol_version not in MODERN_PROTOCOL_VERSIONS:
        return False
    capabilities = ctx.session.client_capabilities
    extensions = capabilities.extensions if capabilities else None
    return bool(extensions) and EXTENSION_ID in extensions


class Tasks(Extension):
    identifier = EXTENSION_ID

    def __init__(self, store: TaskStore, audit: AuditLog,
                 principal: Callable[[ServerRequestContext[Any, Any]], str | None],
                 tools: frozenset[str] = TASK_TOOLS) -> None:
        self.store = store
        self.audit = audit
        self.principal = principal
        self.task_tools = tools
        self._gates: dict[str, Gate] = {}
        self._jobs: set[asyncio.Future[HandlerResult]] = set()

    def methods(self) -> Sequence[MethodBinding]:
        versions = frozenset(MODERN_PROTOCOL_VERSIONS)
        return (
            MethodBinding("tasks/get", TaskIdParams, self._get, versions),
            MethodBinding("tasks/cancel", TaskIdParams, self._cancel, versions),
            MethodBinding("tasks/update", TaskUpdateParams, self._update, versions),
        )

    def _owner(self, ctx: ServerRequestContext[Any, Any]) -> str:
        return self.principal(ctx) or ""

    def _lookup(self, ctx: ServerRequestContext[Any, Any], task_id: str) -> TaskRecord:
        record = self.store.get(task_id, self._owner(ctx))
        if record is None:
            raise MCPError(code=INVALID_PARAMS, message="Unknown task (it may have expired)")
        return record

    async def _get(self, ctx: ServerRequestContext[Any, Any], params: TaskIdParams) -> dict[str, Any]:
        record = self._lookup(ctx, params.task_id)
        return {**record.wire(self.store.clock()), "resultType": "complete"}

    async def _cancel(self, ctx: ServerRequestContext[Any, Any], params: TaskIdParams) -> dict[str, Any]:
        record = self._lookup(ctx, params.task_id)
        if record.status not in TERMINAL:
            gate = self._gates.get(record.task_id)
            if gate is not None:
                gate.cancel()
            if self.store.finish(record.task_id, "cancelled", message=CANCELLED_MESSAGE):
                self.audit.record(tool="tasks/cancel", task=record.task_id, task_tool=record.tool,
                                  label=record.label, outcome="cancelled")
        return {"resultType": "complete"}

    async def _update(self, ctx: ServerRequestContext[Any, Any], params: TaskUpdateParams) -> dict[str, Any]:
        self._lookup(ctx, params.task_id)  # no task here ever asks for input; ignore any responses
        return {"resultType": "complete"}

    async def intercept_tool_call(self, params: CallToolRequestParams, ctx: ServerRequestContext[Any, Any],
                                  call_next: CallNext) -> HandlerResult:
        if params.name not in self.task_tools or not client_declared(ctx):
            return await call_next(ctx)
        gate = Gate(self.store, self._owner(ctx), params.name, asyncio.get_running_loop())
        token = _GATE.set(gate)
        try:
            # The job copies the context (with the gate) now; anyio carries it into the tool's thread.
            job = asyncio.ensure_future(call_next(ctx))
        finally:
            _GATE.reset(token)
        self._jobs.add(job)
        job.add_done_callback(self._jobs.discard)
        waiter = asyncio.ensure_future(gate.started.wait())
        try:
            await asyncio.wait({job, waiter}, return_when=asyncio.FIRST_COMPLETED)
        except asyncio.CancelledError:
            with gate._lock:
                gate.abandoned = gate.record is None
            if gate.abandoned:
                job.cancel()
            raise
        finally:
            waiter.cancel()
        with gate._lock:
            record = gate.record
            gate.abandoned = record is None
        if record is None:
            return job.result()  # finished before the commit point: the ordinary inline answer
        self._gates[record.task_id] = gate
        job.add_done_callback(lambda fut, rec=record: self._finished(rec, fut))
        self.audit.record(tool=params.name, task=record.task_id, label=record.label, outcome="task_started")
        return {**record.wire(), "resultType": "task"}

    def _finished(self, record: TaskRecord, fut: asyncio.Future[HandlerResult]) -> None:
        self._gates.pop(record.task_id, None)
        if fut.cancelled():
            self.store.finish(record.task_id, "failed", message=LOST_MESSAGE,
                              error={"code": INTERNAL_ERROR, "message": LOST_MESSAGE})
            return
        exc = fut.exception()
        if exc is not None:
            if isinstance(exc, MCPError):
                error = {"code": exc.error.code, "message": exc.error.message}
            else:
                log.error("background job %s raised", record.task_id, exc_info=exc)
                error = {"code": INTERNAL_ERROR, "message": "The background job failed unexpectedly."}
            self.store.finish(record.task_id, "failed", message=error["message"], error=error)
            return
        self.store.finish(record.task_id, "completed", result=_dump(fut.result()),
                          message=f"Finished {record.label}")
