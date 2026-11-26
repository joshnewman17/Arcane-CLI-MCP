"""The playbooks served as skills (MCP extension ``io.modelcontextprotocol/skills``, SEP-2640).

Hosts that support the extension list the playbooks with ``skills/list``, fetch one entry with
``skills/get`` and read its files with the ordinary ``resources/read``, loading a playbook only when a
job needs it. The files are the same ``skills/<name>/SKILL.md`` (and ``templates/``) that
``arcane_playbook``, the per-playbook prompts and the Claude plugin use, so there is one source.

Everything here is static text read once from the bundled ``skills/`` directory at startup: no
runtime data (container names, logs, template text) ever goes into a skill, so a skill can't become a
prompt-injection channel. A skill carries no scripts and can't widen the command policy either; every
command still goes through ``policy.py``.

The SDK (``mcp`` 2.3) has no skills helper, so this is a small ``Extension`` with two new request
methods and one text resource per file. No ``directoryRead``: each skill's manifest already lists every
file, so ``resources/directory/read`` isn't needed.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from mcp.server.context import ServerRequestContext
from mcp.server.extension import Extension, MethodBinding, ResourceBinding
from mcp.server.mcpserver.resources import TextResource
from mcp.shared.exceptions import MCPError
from mcp_types import INVALID_PARAMS, PaginatedRequestParams, RequestParams

from .playbooks import Playbooks

EXTENSION_ID = "io.modelcontextprotocol/skills"
SCHEME = "skill://"
# Freshness hint for hosts: the files only change when the image is redeployed.
TTL_MS = 300_000
# The playbooks are the same for every caller (and public in the repo), so a shared cache is fine.
CACHE_SCOPE = "public"
_MIME = {".md": "text/markdown", ".yml": "application/yaml", ".yaml": "application/yaml"}


class SkillsGetParams(RequestParams):
    uri: str


@dataclass(frozen=True)
class SkillFile:
    uri: str
    text: str
    digest: str
    size: int
    mime_type: str


@dataclass(frozen=True)
class Skill:
    name: str
    uri: str
    frontmatter: dict[str, Any]
    files: tuple[SkillFile, ...]

    def entry(self) -> dict[str, Any]:
        return {
            "uri": self.uri,
            "frontmatter": self.frontmatter,
            "resources": [{"uri": f.uri, "digest": f.digest, "size": f.size} for f in self.files],
        }


def _load(playbooks: Playbooks) -> dict[str, Skill]:
    skills: dict[str, Skill] = {}
    for playbook in playbooks:
        root = playbook.path.parent
        # The spec requires the URI's last path segment to equal frontmatter.name.
        if playbook.name != root.name:
            raise ValueError(f"skill {root.name!r} has frontmatter name {playbook.name!r}; they must match")
        if not playbook.description:
            raise ValueError(f"skill {playbook.name!r} has no description")
        paths = [playbook.path, *sorted(p for p in (root / "templates").glob("*") if p.is_file())]
        files = []
        for path in paths:
            raw = path.read_bytes()
            rel = path.relative_to(root).as_posix()
            files.append(SkillFile(
                uri=f"{SCHEME}{playbook.name}/{rel}",
                # Served byte for byte, frontmatter included, so the digest matches what the host reads.
                text=raw.decode("utf-8"),
                digest="sha256:" + hashlib.sha256(raw).hexdigest(),
                size=len(raw),
                mime_type=_MIME.get(path.suffix, "text/plain"),
            ))
        skills[playbook.name] = Skill(playbook.name, files[0].uri, dict(playbook.meta), tuple(files))
    return skills


class Skills(Extension):
    """Serve the bundled playbooks as MCP skills."""

    identifier = EXTENSION_ID

    def __init__(self, playbooks: Playbooks) -> None:
        self._skills = _load(playbooks)
        self._by_uri = {s.uri: s for s in self._skills.values()}

    def __bool__(self) -> bool:
        return bool(self._skills)

    @property
    def names(self) -> list[str]:
        return list(self._skills)

    def settings(self) -> dict[str, Any]:
        return {}

    def resources(self) -> Sequence[ResourceBinding]:
        return [
            ResourceBinding(resource=TextResource(
                uri=f.uri, name=f.uri.removeprefix(SCHEME), mime_type=f.mime_type, text=f.text,
                description=(f"Skill {s.name}: {s.frontmatter.get('description', '')}" if f.uri == s.uri
                             else f"Supporting file of the {s.name} skill."),
            ))
            for s in self._skills.values() for f in s.files
        ]

    def methods(self) -> Sequence[MethodBinding]:
        return [
            MethodBinding("skills/list", PaginatedRequestParams, self._list),
            MethodBinding("skills/get", SkillsGetParams, self._get),
        ]

    def list_result(self, cursor: str | None = None) -> dict[str, Any]:
        # Ten small skills fit on one page, so this server never issues a cursor; any cursor is invalid.
        if cursor:
            raise MCPError(code=INVALID_PARAMS, message="Invalid cursor", data={"cursor": cursor})
        return {"resultType": "complete", "skills": [s.entry() for s in self._skills.values()],
                "ttlMs": TTL_MS, "cacheScope": CACHE_SCOPE}

    def get_result(self, uri: str) -> dict[str, Any]:
        skill = self._by_uri.get(uri)
        if skill is None:
            raise MCPError(code=INVALID_PARAMS, message=f"Unknown skill: {uri[:200]}", data={"uri": uri[:200]})
        return {"resultType": "complete", "skill": skill.entry(), "ttlMs": TTL_MS, "cacheScope": CACHE_SCOPE}

    async def _list(self, ctx: ServerRequestContext[Any, Any], params: PaginatedRequestParams) -> dict[str, Any]:
        return self.list_result(params.cursor if params else None)

    async def _get(self, ctx: ServerRequestContext[Any, Any], params: SkillsGetParams) -> dict[str, Any]:
        return self.get_result(params.uri)
