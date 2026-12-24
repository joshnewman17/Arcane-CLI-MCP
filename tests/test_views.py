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
    "patch_board": "arcane_patch_board",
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
    # Nothing can approve or override a guard, and the view has no other way out than its own tool and the
    # hand-off "Send to chat" message (see test_send_to_chat_is_the_only_message_and_only_from_handoffs).
    for banned in ("confirm", "allow_self", "ui/open-link", "ui/update-model-context", "sampling/", "resources/read"):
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


def test_send_to_chat_is_the_only_message_and_only_from_handoffs():
    # The one thing a view may post into the chat is the hand-off command the server built, as a user message.
    assert SHARED_JS.count('request("ui/message"') == 1
    assert 'role: "user"' in SHARED_JS
    # Only handoffBlock calls it, and what it sends is the same text it shows and copies.
    callers = [m.start() for m in re.finditer(r"sendToChat\(", SHARED_JS)]
    definition = SHARED_JS.index("async function sendToChat(")
    handoff_fn = SHARED_JS.index("function handoffBlock(")
    assert [c for c in callers if c != definition + len("async function ")] and all(
        c == definition + len("async function ") or c > handoff_fn for c in callers)
    assert 'bridge.sendToChat("Please run this from the Arcane board: " + text' in SHARED_JS
    assert 'const text = "arcane_run " + JSON.stringify(call);' in SHARED_JS
    # Never offered for templates that need the user's input, blocked commands, or without host support.
    assert "bridge.canMessage() && !h.needs_input && h.approval !== \"blocked\"" in SHARED_JS
    assert "hostCaps.message && hostCaps.message.text" in SHARED_JS
    # No view writes its own message: the shared bridge is the only place that talks to the host.
    for name in VIEWS:
        assert "sendToChat" not in ui._read(f"{name}.html")


def test_narrow_answers_drop_empty_tiles_and_list_controls():
    """A card about one app or one project shows only the tiles that say something, and no sort/filter controls."""
    from arcane_mcp.ui import load_view
    shared = load_view("status_board")
    assert "function tileRow(" in shared and "function showControls(" in shared
    for name in ("status_board", "updates_board", "vuln_board", "project_view", "patch_board"):
        html = load_view(name)
        assert "tileRow([" in html, name
    for name in ("status_board", "updates_board", "vuln_board"):
        assert "showControls(" in load_view(name).split("function showControls(")[1], name
