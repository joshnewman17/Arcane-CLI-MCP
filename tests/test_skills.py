"""Keep the skills well-formed: frontmatter, tool names, README listing, templates."""

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
SKILLS = sorted(p for p in (ROOT / "skills").iterdir() if p.is_dir())
TOOLS = {"arcane_run", "arcane_cli_help", "arcane_api_get", "arcane_environments", "arcane_project_compose", "arcane_project_create", "arcane_playbook", "arcane_logs", "arcane_docs",
         "arcane_status_board", "arcane_updates_board", "arcane_disk_board", "arcane_vuln_board", "arcane_patch_board", "arcane_project_view",
         "arcane_template_read", "arcane_template_deploy", "arcane_template_save",
         "arcane_container_edit", "arcane_container_create", "arcane_project_file", "arcane_image_build", "arcane_update_sequence",
         "arcane_env_copy", "arcane_container_convert", "arcane_container_cutover", "arcane_env_fill", "arcane_global_secret",
         "arcane_project_migrate",
         "arcane_patch_image", "arcane_patch_deployment", "arcane_patch_settings", "arcane_check"}


def frontmatter(path: Path) -> dict:
    text = path.read_text()
    match = re.match(r"^---\n(.*?)\n---\n", text, re.S)
    assert match, f"{path} has no YAML frontmatter"
    return yaml.safe_load(match.group(1))


@pytest.mark.parametrize("skill", SKILLS, ids=lambda p: p.name)
def test_frontmatter(skill):
    meta = frontmatter(skill / "SKILL.md")
    assert meta["name"] == skill.name
    assert isinstance(meta["description"], str) and 40 < len(meta["description"]) <= 1024


@pytest.mark.parametrize("skill", SKILLS, ids=lambda p: p.name)
def test_only_real_tools_referenced(skill):
    named = set(re.findall(r"\barcane_[a-z_]+\b", (skill / "SKILL.md").read_text()))
    assert named <= TOOLS, named - TOOLS


@pytest.mark.parametrize("skill", SKILLS, ids=lambda p: p.name)
def test_boards_only_on_request(skill):
    # Every board call puts a card in the chat, so a playbook reads with arcane_check and may name a board only
    # in its Tools line or next to the condition that the user asked for it.
    body = (skill / "SKILL.md").read_text()
    for para in re.split(r"\n\s*\n|\n(?=\s*(?:-|\d+\.) )", body):
        if re.search(r"\barcane_(\w+_board|project_view)\b", para) and not para.startswith("Tools:"):
            assert re.search(r"only\s+(if|when)\s+the\s+user|wants\s+to\s+go\s+through", para), para


@pytest.mark.parametrize("skill", SKILLS, ids=lambda p: p.name)
def test_listed_in_readme(skill):
    assert f"skills/{skill.name}/SKILL.md" in (ROOT / "README.md").read_text()


def _filled(path: Path) -> str:
    return re.sub(r"<[a-z-]+>", lambda m: "8080" if m.group(0) == "<container-port>" else "example",
                  path.read_text())


def test_deploy_templates_parse():
    templates = ROOT / "skills" / "arcane-github-deploy" / "templates"
    workflow = yaml.safe_load(_filled(templates / "github-workflow.yml"))
    assert set(workflow["jobs"]) == {"test", "image"}
    assert workflow["jobs"]["image"]["permissions"]["packages"] == "write"
    compose = yaml.safe_load(_filled(templates / "compose.yaml"))
    service = compose["services"]["example"]
    assert service["image"] == "ghcr.io/example/example:latest"
    assert service["env_file"] == ".env" and "build" not in service


def test_template_matches_this_repos_workflow():
    # The template is this repo's own (proven) workflow with a generic test job.
    ours = yaml.safe_load((ROOT / ".github" / "workflows" / "image.yml").read_text())
    template = yaml.safe_load((ROOT / "skills" / "arcane-github-deploy" / "templates" / "github-workflow.yml").read_text())
    assert ours["jobs"]["image"] == template["jobs"]["image"]
    # Two publishes of one ref must not race for :latest (an older run finishing last would roll it back).
    assert ours["jobs"]["image"]["concurrency"] == {"group": "image-${{ github.ref }}", "cancel-in-progress": False}


def test_readme_project_compose_parses():
    # The compose file README section 3b tells the user to paste into Arcane.
    readme = (ROOT / "README.md").read_text()
    section = readme[readme.index("## 3b. Deploy as an Arcane project"):readme.index("## 4. Connect Claude")]
    block = re.search(r"```yaml\n(.*?)```", section, re.S).group(1)
    compose = yaml.safe_load(re.sub(r"(?m)^   ", "", block))
    service, tunnel = compose["services"]["arcane-cli-mcp"], compose["services"]["cloudflared"]
    assert service["image"] == "ghcr.io/joshnewman17/arcane-cli-mcp:latest"
    assert service["read_only"] is True and "build" not in service
    # Isolated-network pattern: static IPs on an external network, nothing published, Access mode on.
    assert "ports" not in service and "ports" not in tunnel
    assert service["networks"]["dmz"]["ipv4_address"] == "192.168.50.10"
    assert tunnel["networks"]["dmz"]["ipv4_address"] == "192.168.50.11"
    assert compose["networks"]["dmz"]["external"] is True
    assert {"CF_ACCESS_TEAM_DOMAIN", "CF_ACCESS_AUD", "ARCANE_API_KEY"} <= set(service["environment"])
    # Secrets go only where they're needed: no env_file, tunnel token only on cloudflared.
    assert "env_file" not in service and "TUNNEL_TOKEN" not in service["environment"]
    assert "ARCANE_API_KEY" not in tunnel["environment"]


def test_plugin_manifests():
    import json
    plugin = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text())
    market = json.loads((ROOT / ".claude-plugin" / "marketplace.json").read_text())
    assert plugin["name"] == "arcane"
    assert market["plugins"][0]["name"] == plugin["name"] and market["plugins"][0]["source"] == "./"


def test_server_serves_the_same_files_as_the_plugin():
    from arcane_mcp.playbooks import Playbooks, default_root
    assert default_root() == ROOT / "skills"
    assert {p.name for p in Playbooks()} == {s.name for s in SKILLS}


def test_playbook_names_resolve_without_the_prefix():
    from arcane_mcp.playbooks import Playbooks
    books = Playbooks()
    for name in ("arcane-safe-updates", "safe-updates", "Safe updates", "safe_updates", "arcane-safe-update"):
        got = books.get(name)
        assert got["ok"] and got["name"] == "arcane-safe-updates", name
    assert books.get("nope")["ok"] is False
    assert books.get("arcane")["ok"] is False  # ambiguous: never guesses between playbooks
