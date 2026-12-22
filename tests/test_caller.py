"""Per-request read-only mode (caller.py): one decision point, sticky across threads and background tasks."""

from __future__ import annotations

import ast
import asyncio
from pathlib import Path

import anyio
import anyio.to_thread
import pytest

from arcane_mcp import caller
from arcane_mcp.caller import Caller, bound, effective_readonly, readonly_cause

from .conftest import make_settings

SRC = Path(__file__).resolve().parent.parent / "src" / "arcane_mcp"
# The only places that may read `settings.readonly` itself. Everything that decides whether a write may run
# must call caller.effective_readonly(settings), so MCP_AUTH_TOKEN_READONLY applies to it too.
ALLOWED = {
    ("caller.py", None),  # effective_readonly / readonly_cause themselves
    ("config.py", None),  # the setting's definition
    ("server.py", "healthz"),  # the unauthenticated health report shows the server-wide setting
    ("server.py", "main"),  # startup log
}


def _settings_readonly_reads(path: Path) -> list[tuple[int, str | None]]:
    found: list[tuple[int, str | None]] = []

    def visit(node: ast.AST, func: str | None) -> None:
        for child in ast.iter_child_nodes(node):
            name = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else func
            if isinstance(child, ast.Attribute) and child.attr == "readonly":
                base = child.value
                base_name = base.attr if isinstance(base, ast.Attribute) else getattr(base, "id", "")
                if base_name.endswith("settings"):
                    found.append((child.lineno, name))
            visit(child, name)

    visit(ast.parse(path.read_text(), filename=str(path)), None)
    return found


def test_no_write_path_reads_settings_readonly_directly():
    offenders = []
    for path in sorted(SRC.rglob("*.py")):
        rel = path.name if path.parent == SRC else str(path.relative_to(SRC))
        for line, func in _settings_readonly_reads(path):
            if (rel, None) not in ALLOWED and (rel, func) not in ALLOWED:
                offenders.append(f"{rel}:{line} ({func})")
    assert not offenders, ("use caller.effective_readonly(settings) instead of settings.readonly, so per-caller "
                           "read-only mode (MCP_AUTH_TOKEN_READONLY) applies: " + ", ".join(offenders))


def test_the_guard_sees_the_usual_spellings(tmp_path):
    sample = tmp_path / "x.py"
    sample.write_text("def f(self, settings):\n    return self.settings.readonly or settings.readonly or "
                      "self.runner.settings.readonly or other.readonly\n")
    assert [line for line, _ in _settings_readonly_reads(sample)] == [2, 2, 2]


def test_effective_readonly_and_cause(tmp_path):
    rw, ro = make_settings(tmp_path), make_settings(tmp_path, readonly=True)
    assert not effective_readonly(rw) and effective_readonly(ro)
    with bound(Caller("token:hermes", "token", readonly=True)):
        assert effective_readonly(rw) and "MCP_AUTH_TOKEN_READONLY" in readonly_cause(rw)
        assert readonly_cause(ro) == "ARCANE_MCP_READONLY=true"
    assert not effective_readonly(rw)


def test_headers_map_to_a_caller():
    c = Caller.from_headers({caller.USER_HEADER: "token:hermes", caller.AUTH_HEADER: "token",
                             caller.READONLY_HEADER: "1"})
    assert c == Caller("token:hermes", "token", True) and c.is_token
    assert Caller.from_headers({caller.READONLY_HEADER: "true"}).readonly is False  # only the middleware's "1"
    assert Caller.from_headers(None) == Caller()


def test_read_only_is_sticky_in_nested_scopes(tmp_path):
    settings = make_settings(tmp_path)
    with bound(Caller("token:hermes", "token", readonly=True)):
        # A nested binding without the flag (e.g. a code path that can't see the request headers) can't clear it.
        with bound(Caller()) as inner:
            assert inner.readonly and inner.auth == "token" and effective_readonly(settings)
    with bound(Caller("user@example.com", "access")):
        assert not effective_readonly(settings)


@pytest.mark.anyio
@pytest.mark.parametrize("anyio_backend", ["asyncio"])
async def test_read_only_follows_worker_threads_and_background_jobs(tmp_path, anyio_backend):
    """The tool handlers run their work through anyio.to_thread (off_loop) and, for background tasks,
    asyncio.ensure_future (tasks.Tasks.intercept_tool_call): both copy the context, so the flag goes along."""
    settings = make_settings(tmp_path)
    with bound(Caller("token:hermes", "token", readonly=True)):
        in_thread = await anyio.to_thread.run_sync(lambda: effective_readonly(settings))
        job = asyncio.ensure_future(anyio.to_thread.run_sync(lambda: effective_readonly(settings)))
    assert in_thread is True
    assert await job is True  # still read-only after the scope that started it has ended
    assert effective_readonly(settings) is False
