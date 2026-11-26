"""Skills over MCP (io.modelcontextprotocol/skills): the playbooks served as skills."""

from __future__ import annotations

import hashlib
import re

import pytest
import yaml
from mcp import Client
from mcp.shared.exceptions import MCPError

from arcane_mcp.playbooks import Playbooks, default_root
from arcane_mcp.server import build_server
from arcane_mcp.skills_ext import CACHE_SCOPE, EXTENSION_ID, TTL_MS, Skills

from .conftest import make_settings
from arcane_mcp.config import load_settings, write_cli_config

DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
SKILL_DIRS = sorted(p.parent.name for p in default_root().glob("*/SKILL.md"))


async def _request(client: Client, method: str, params: dict) -> dict:
    return await client.session._dispatcher.send_raw_request(method, params, {})


@pytest.fixture
def server(settings):
    return build_server(settings)


@pytest.mark.anyio
async def test_advertised_with_resources(server):
    async with Client(server) as c:
        caps = c.server_capabilities
    assert caps.extensions[EXTENSION_ID] == {}  # no directoryRead: manifests list every file
    assert caps.resources is not None  # the spec requires resources alongside the extension


@pytest.mark.anyio
async def test_list_has_every_playbook(server):
    async with Client(server) as c:
        result = await _request(c, "skills/list", {})
    assert result["resultType"] == "complete"
    assert result["ttlMs"] == TTL_MS and result["cacheScope"] == CACHE_SCOPE
    assert "nextCursor" not in result
    skills = {s["frontmatter"]["name"]: s for s in result["skills"]}
    assert sorted(skills) == SKILL_DIRS and len(skills) >= 10
    for name, skill in skills.items():
        assert set(skill) == {"uri", "frontmatter", "resources"}
        assert skill["uri"] == f"skill://{name}/SKILL.md"
        assert skill["frontmatter"]["description"]
        # SKILL.md itself is in the manifest, first.
        assert skill["resources"][0]["uri"] == skill["uri"]
        for entry in skill["resources"]:
            assert set(entry) == {"uri", "digest", "size"}
            assert DIGEST.match(entry["digest"]) and entry["size"] > 0


@pytest.mark.anyio
async def test_frontmatter_is_the_whole_yaml_block(server):
    async with Client(server) as c:
        result = await _request(c, "skills/list", {})
    for skill in result["skills"]:
        name = skill["frontmatter"]["name"]
        text = (default_root() / name / "SKILL.md").read_text()
        written = yaml.safe_load(text.split("---\n", 2)[1])
        assert skill["frontmatter"] == written


@pytest.mark.anyio
async def test_manifest_digests_match_what_resources_read_returns(server):
    async with Client(server) as c:
        result = await _request(c, "skills/list", {})
        for skill in result["skills"]:
            for entry in skill["resources"]:
                read = await c.read_resource(entry["uri"])
                content = read.contents[0]
                raw = content.text.encode("utf-8")
                assert "sha256:" + hashlib.sha256(raw).hexdigest() == entry["digest"], entry["uri"]
                assert len(raw) == entry["size"], entry["uri"]
                if entry["uri"].endswith("SKILL.md"):
                    assert content.mime_type == "text/markdown"
                    assert content.text.startswith("---\n")  # served as the file, frontmatter included


@pytest.mark.anyio
async def test_templates_are_supporting_files(server):
    async with Client(server) as c:
        result = await _request(c, "skills/get", {"uri": "skill://arcane-github-deploy/SKILL.md"})
        uris = [r["uri"] for r in result["skill"]["resources"]]
        assert uris == ["skill://arcane-github-deploy/SKILL.md",
                        "skill://arcane-github-deploy/templates/compose.yaml",
                        "skill://arcane-github-deploy/templates/github-workflow.yml"]
        read = await c.read_resource(uris[2])
    assert read.contents[0].mime_type == "application/yaml"
    assert read.contents[0].text == (default_root() / "arcane-github-deploy/templates/github-workflow.yml").read_text()


@pytest.mark.anyio
async def test_get_matches_list_entry(server):
    async with Client(server) as c:
        listed = await _request(c, "skills/list", {})
        for skill in listed["skills"]:
            got = await _request(c, "skills/get", {"uri": skill["uri"]})
            assert got["resultType"] == "complete" and got["skill"] == skill
            assert got["ttlMs"] == TTL_MS and got["cacheScope"] == CACHE_SCOPE


@pytest.mark.anyio
@pytest.mark.parametrize("uri", [
    "skill://nope/SKILL.md",
    "skill://arcane-github-deploy/templates/compose.yaml",  # a file, not a skill
    "skill://arcane-safe-updates",
    "file:///etc/passwd",
])
async def test_unknown_skill_is_invalid_params(server, uri):
    async with Client(server) as c:
        with pytest.raises(MCPError) as err:
            await _request(c, "skills/get", {"uri": uri})
    assert err.value.code == -32602


@pytest.mark.anyio
async def test_foreign_cursor_is_invalid_params(server):
    async with Client(server) as c:
        with pytest.raises(MCPError) as err:
            await _request(c, "skills/list", {"cursor": "page-2"})
    assert err.value.code == -32602


@pytest.mark.anyio
async def test_playbook_tool_and_prompts_still_work(server):
    async with Client(server) as c:
        tools = {t.name for t in (await c.list_tools()).tools}
        prompts = {p.name for p in (await c.list_prompts()).prompts}
        r = await c.call_tool("arcane_playbook", {"name": "arcane-safe-updates"})
    assert "arcane_playbook" in tools
    assert set(SKILL_DIRS) <= prompts
    assert not r.is_error and "arcane_updates_board" in r.structured_content["playbook"]


@pytest.mark.anyio
async def test_skills_can_be_turned_off(tmp_path):
    off = make_settings(tmp_path, skills_enabled=False)
    write_cli_config(off)
    async with Client(build_server(off)) as c:
        assert EXTENSION_ID not in (c.server_capabilities.extensions or {})
        resources = (await c.list_resources()).resources
        assert not any(str(r.uri).startswith("skill://") for r in resources)
        with pytest.raises(MCPError):
            await _request(c, "skills/list", {})
        tools = {t.name for t in (await c.list_tools()).tools}
    assert "arcane_playbook" in tools


@pytest.mark.anyio
async def test_skills_work_without_ui(tmp_path):
    # SKILLS_ENABLED doesn't depend on UI_ENABLED.
    s = make_settings(tmp_path, ui_enabled=False)
    write_cli_config(s)
    async with Client(build_server(s)) as c:
        result = await _request(c, "skills/list", {})
    assert len(result["skills"]) == len(SKILL_DIRS)


def test_skills_enabled_setting(tmp_path):
    base = {"ARCANE_URL": "http://arcane.test:3552", "ARCANE_API_KEY": "k", "ALLOW_NO_AUTH": "true",
            "ARCANE_MCP_STATE_DIR": str(tmp_path)}
    assert load_settings(base).skills_enabled is True
    assert load_settings({**base, "SKILLS_ENABLED": "false"}).skills_enabled is False


def _write_skill(root, folder, frontmatter):
    (root / folder).mkdir(parents=True)
    (root / folder / "SKILL.md").write_text(f"---\n{frontmatter}\n---\n\n# Body\n")


def test_name_must_match_folder(tmp_path):
    _write_skill(tmp_path, "arcane-x", "name: arcane-y\ndescription: d")
    with pytest.raises(ValueError, match="must match"):
        Skills(Playbooks(tmp_path))


def test_description_is_required(tmp_path):
    _write_skill(tmp_path, "arcane-x", "name: arcane-x")
    with pytest.raises(ValueError, match="no description"):
        Skills(Playbooks(tmp_path))


def test_skill_text_is_static(tmp_path):
    # Loaded once at startup: a change on disk afterwards doesn't reach clients until a restart,
    # and the digest always describes the text actually served.
    _write_skill(tmp_path, "arcane-x", "name: arcane-x\ndescription: d")
    skills = Skills(Playbooks(tmp_path))
    (tmp_path / "arcane-x" / "SKILL.md").write_text("changed")
    (binding,) = skills.resources()
    entry = skills.get_result("skill://arcane-x/SKILL.md")["skill"]["resources"][0]
    assert binding.resource.text.endswith("# Body\n")
    assert entry["digest"] == "sha256:" + hashlib.sha256(binding.resource.text.encode()).hexdigest()
