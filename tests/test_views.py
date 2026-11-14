"""Every MCP Apps view: self-contained, read-only, and linked to exactly one tool of its own."""

import re

import pytest

from arcane_mcp import ui
from arcane_mcp.ui import load_view

# view name -> the one tool it may call
VIEWS = {
    "status_board": "arcane_status_board",
    "updates_board": "arcane_updates_board",
    "disk_board": "arcane_disk_board",
    "vuln_board": "arcane_vuln_board",
    "project_view": "arcane_project_view",
}
SHARED_JS = ui._read("_shared.js")


@pytest.mark.parametrize("name,tool", VIEWS.items())
def test_view_is_self_contained_and_read_only(name, tool):
    html = load_view(name)
    # No external scripts, styles or network calls (the resource declares no CSP domains).
    assert not re.search(r"<(script|link|img|iframe)[^>]+(src|href)=", html)
    for banned in ("fetch(", "XMLHttpRequest", "WebSocket", "innerHTML", "insertAdjacentHTML", "document.write"):
        assert banned not in html
    # The only tool the view can call is its own, and that call lives in the shared bridge.
    assert re.findall(r'request\("tools/call", \{ name: (\w+)', html) == ["TOOL"]
    assert f'const TOOL = "{tool}";' in html
    # Nothing can approve or override a guard, and the view never posts into the chat.
    for banned in ("confirm", "allow_self", "ui/message"):
        assert banned not in html
    # arcane_run may only appear as display text in a hand-off, never as a call target.
    assert tool != "arcane_run" and not re.search(r"name:\s*[\"']arcane_run", html)
    # Shared markers are all inlined.
    assert "/*@shared" not in html


def test_shared_script_calls_only_the_view_tool():
    assert re.findall(r'request\("tools/call", \{ name: (\w+)', SHARED_JS) == ["TOOL"]


def test_missing_marker_is_an_error():
    with pytest.raises(ValueError, match="shared-js"):
        ui.inline_shared("<style>/*@shared-css*/</style>", "a", "b")
    with pytest.raises(ValueError, match="shared-css"):
        ui.inline_shared("<script>/*@shared-js*/</script>", "a", "b")
    with pytest.raises(ValueError):
        ui.inline_shared("/*@shared-css*//*@shared-css*//*@shared-js*/", "a", "b")
    assert ui.inline_shared("/*@shared-css*//*@shared-js*/", "a", "b") == "ab"
