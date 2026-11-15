"""The hand-off buttons in the shared view script, run for real under node against a DOM stub."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent
SHARED_JS = ROOT.parent / "src" / "arcane_mcp" / "ui" / "_shared.js"
CMD = 'arcane_run {"args":["containers","update","SearXNG"],"env_id":"0"}'

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


@pytest.fixture(scope="module")
def r():
    out = subprocess.run(["node", str(ROOT / "js" / "handoff_harness.js"), str(SHARED_JS)], capture_output=True,
                         text=True, timeout=30, check=True)
    return json.loads(out.stdout)


def test_routine_command_is_sent_as_a_user_message(r):
    s = r["routine"]
    # A plain action button with the server's label; the command text is tucked behind "Show command".
    assert s["hasSend"] and s["sendLabel"] == "Update SearXNG" and s["commandHidden"]
    assert s["hasCopy"]
    assert s["message"] == {"role": "user", "content": [{"type": "text",
                                                        "text": "Please run this from the Arcane board: " + CMD}]}
    assert s["buttonAfter"] == "Sent" and any("Claude runs it there" in t for t in s["note"])


def test_commands_that_ask_first_tell_claude_to_check_with_the_user(r):
    text = r["asksFirst"]["message"]["content"][0]["text"]
    assert text.startswith("Please run this from the Arcane board: arcane_run {") and text.endswith(
        " Check with me before you run it.")
    assert r["asksFirst"]["sendLabel"] == "Update SearXNG" and "Claude will ask you first" in " ".join(r["asksFirst"]["note"])


def test_a_rejected_message_falls_back_to_copy(r):
    s = r["rejected"]
    assert s["buttonAfter"] == "Not sent" and any("Show command and paste" in t for t in s["note"])
    assert s["hasCopy"]


@pytest.mark.parametrize("case", ["template", "blocked", "noHostSupport", "selfTarget"])
def test_no_send_button_where_it_would_be_wrong(r, case):
    s = r[case]
    assert not s["hasSend"] and s["messages"] == 0


def test_templates_and_unsupported_hosts_show_the_command_with_copy(r):
    assert r["template"]["hasCopy"] and r["noHostSupport"]["hasCopy"]
    assert not r["template"]["commandHidden"] and not r["noHostSupport"]["commandHidden"]
    assert not r["selfTarget"]["hasCopy"]  # the MCP server's own project: Arcane UI only
