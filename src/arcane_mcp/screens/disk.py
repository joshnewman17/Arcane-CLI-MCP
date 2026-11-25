"""Disk review: what takes space, what is safe to look at removing, and the commands that would do it.

Fed by ``volumes sizes``, ``images list --all``, ``containers list --all`` and ``images counts``;
``volume=<name>`` adds ``volumes usage <name>``. Everything is a suggestion: removal commands are
display-only hand-offs (see ``_common.handoff``) that ``arcane_run`` would ask about first.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..cli import CliRunner
from ..compact import human_size
from . import _common as common
from ._common import MAX_ROWS, Item, _items

KEEP_HINT = re.compile(r"db|postgres|mysql|data|media|config", re.I)
# Arcane's own volumes (system backups, scan and backup caches). No container references them between runs, so
# "unreferenced" would otherwise offer them for deletion, but arcane-backups holds the only copy of your backups.
ARCANE_OWN = re.compile(r"^arcane[-_]", re.I)
_VOLUME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
MAX_USAGE_DETAIL_CHARS = 4000
STOPPED = ("exited", "created")


def _is_self_volume(settings: Any, name: str) -> bool:
    own = (settings.self_project or "").lower()
    return bool(own) and name.lower().startswith(own + "_")


def _volume_row(settings: Any, v: Item, env: str, anonymous: bool) -> Item:
    name = str(v.get("name"))
    row: Item = {"name": name, "size": v.get("size"), "bytes": v.get("bytes") or 0, "refCount": v.get("refCount")}
    if _is_self_volume(settings, name):
        return {**row, "candidate": False, "self": True, "why": "belongs to this MCP server"}
    if v.get("refCount") != 0:
        return {**row, "candidate": False, "why": "a container uses it"}
    if not anonymous and ARCANE_OWN.match(name):
        return {**row, "candidate": False, "protected": True,
                "why": "Arcane's own volume (backups or scan cache); not offered for cleanup. "
                       "Manage it in Arcane (Settings, Backups)"}
    row["candidate"] = True
    if anonymous:
        row["why"] = "unreferenced anonymous volume with data (often a cache or a removed container's data)"
        return row
    row["why"] = "no container references it"
    if KEEP_HINT.search(name):
        row["keep_hint"] = "the name suggests real data; check who used it before deleting"
    return row


def _usage(runner: CliRunner, volume: str, env: str) -> Item:
    if not _VOLUME.match(volume):
        return {"volume": volume[:80], "ok": False, "error": "volume must be a volume name (letters, digits, '.', '_', '-')"}
    res = common.run_ro(runner, ["volumes", "usage", volume], env)
    if not res.get("ok"):
        return {"volume": volume, "ok": False, "error": common.error_of(res)}
    data = res.get("data")
    users = sorted(set(_user_names(data)))
    out: Item = {"volume": volume, "ok": True, "in_use_by": users}
    if len(json.dumps(data, default=str)) <= MAX_USAGE_DETAIL_CHARS:
        out["detail"] = data
    return out


def _user_names(obj: Any) -> list[str]:
    """Names of whatever Arcane says uses a volume. The payload shape isn't pinned, so look defensively."""
    names: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in ("containers", "usedBy", "users", "projects", "services") and isinstance(value, list):
                for entry in value:
                    if isinstance(entry, str):
                        names.append(entry.lstrip("/"))
                    elif isinstance(entry, dict):
                        n = entry.get("name") or entry.get("containerName") or (entry.get("names") or [None])[0]
                        if isinstance(n, str):
                            names.append(n.lstrip("/"))
            else:
                names += _user_names(value)
    elif isinstance(obj, list):
        for entry in obj:
            names += _user_names(entry)
    return names


def collect(runner: CliRunner, env_id: str | None = None, volume: str | None = None) -> Item:
    settings = runner.settings
    payload, env = common.envelope(runner, env_id)
    if env is None:
        return payload
    sizes_r = common.run_ro(runner, ["volumes", "sizes"], env)
    images_r = common.run_ro(runner, ["images", "list", "--all"], env)
    containers_r = common.run_ro(runner, ["containers", "list", "--all"], env)
    counts_r = common.run_ro(runner, ["images", "counts"], env)
    errors = [common.error_of(r) for r in (sizes_r, images_r, containers_r) if not r.get("ok")]

    sizes = sizes_r.get("data") if isinstance(sizes_r.get("data"), dict) else {}
    summary = sizes.get("summary") or {}
    named = [_volume_row(settings, v, env, False) for v in sizes.get("named") or [] if isinstance(v, dict)]
    anonymous = [_volume_row(settings, v, env, True) for v in sizes.get("anonymous") or [] if isinstance(v, dict)]

    candidates: list[Item] = []
    for v in sorted((v for v in named if v["candidate"]), key=lambda v: -v["bytes"]):
        c: Item = {"kind": "volume", "title": v["name"], "size": v["size"], "bytes": v["bytes"], "why": v["why"],
                   "handoff": common.handoff(f"Delete volume {v['name']}", ["volumes", "delete", v["name"]], env)}
        if v.get("keep_hint"):
            c["keep_hint"] = v["keep_hint"]
        candidates.append(c)

    protected = [v["name"] for v in named if v.get("protected")]
    prune_warning = (f"`volumes prune` removes every unused volume ({summary.get('unreferenced_count', '?')}, "
                     f"{summary.get('unreferenced_size', '?')}), including the named ones above"
                     + (f" and Arcane's own ({', '.join(protected)}), which hold your backups and scan data" if protected else "")
                     + ", not only these.")

    empty_anon = int(summary.get("anonymous_unreferenced_empty") or 0)
    if empty_anon:
        candidates.append({
            "kind": "anonymous_volumes", "title": f"{empty_anon} empty anonymous volumes (0 B)", "count": empty_anon,
            "why": "unreferenced and empty; they only clutter the list",
            "warning": prune_warning,
            "handoff": common.handoff("Delete all unused volumes", ["volumes", "prune"], env)})

    images = [i for i in _items(images_r)]
    unused = [i for i in images if i.get("inUse") is False]
    unused_mb = sum(i.get("sizeMB") or 0 for i in unused)
    if unused:
        candidates.append({
            "kind": "images", "title": f"{len(unused)} unused images ({unused_mb} MB)", "count": len(unused),
            "mb": unused_mb, "why": "no container uses them; they are pulled again when needed",
            "items": [{"name": (i.get("tags") or [i.get("id") or "?"])[0], "mb": i.get("sizeMB") or 0}
                      for i in sorted(unused, key=lambda i: -(i.get("sizeMB") or 0))[:MAX_ROWS]],
            "handoff": common.handoff("Remove unused images", ["images", "prune"], env)})

    stopped = [c for c in _items(containers_r) if c.get("state") in STOPPED]
    if stopped:
        candidates.append({
            "kind": "containers", "title": f"{len(stopped)} stopped containers (review only)", "count": len(stopped),
            "why": "stopped or never started; a leftover next to a running project of the same name may be a duplicate",
            "items": [{k: c[k] for k in ("name", "state", "status", "project", "image") if c.get(k)}
                      for c in stopped[:MAX_ROWS]]})

    handoffs = [
        common.handoff("Remove dangling images", ["images", "prune", "--dangling"], env),
        common.handoff("Remove all unused images", ["images", "prune"], env),
        common.handoff("Remove unused networks", ["networks", "prune"], env),
        {**common.handoff("Delete all unused volumes", ["volumes", "prune"], env), "warning": prune_warning},
    ]

    counts_data = counts_r.get("data") if counts_r.get("ok") else None
    counts_data = counts_data.get("data") if isinstance(counts_data, dict) and isinstance(counts_data.get("data"), dict) \
        else counts_data
    image_counts = {k: v for k, v in counts_data.items() if isinstance(v, (int, float)) and not isinstance(v, bool)} \
        if isinstance(counts_data, dict) else {}

    payload.update(
        volumes={"summary": summary, "named": named, "anonymous": anonymous, "note": sizes.get("note")},
        images={"total": len(images), "unused": len(unused), "unused_mb": unused_mb, "counts": image_counts},
        candidates=candidates, handoffs=handoffs,
        reclaimable=_reclaimable(summary, named, anonymous, unused_mb),
    )
    if volume:
        payload["usage"] = _usage(runner, volume, env)
    if any(r.get("truncated") for r in (sizes_r, images_r, containers_r)):
        payload["truncated"] = True
    if errors:
        payload.update(ok=False, error="; ".join(errors))
    return payload


def _reclaimable(summary: Item, named: list[Item], anonymous: list[Item], unused_mb: int) -> Item:
    """What a prune would remove, and the honest part of it: unreferenced volumes minus the ones the
    board never offers (Arcane's own backups/scan cache, this server's own), plus unused images."""
    unreferenced = summary.get("unreferenced_bytes")
    if not isinstance(unreferenced, (int, float)):  # no summary: add up the rows we have
        unreferenced = sum(v["bytes"] for v in named + anonymous if v.get("refCount") == 0)
    unreferenced = int(unreferenced)
    kept = sum(v["bytes"] for v in named if v.get("refCount") == 0 and (v.get("protected") or v.get("self")))
    review = max(0, unreferenced - kept)
    return {"volumes_bytes": unreferenced,
            "volumes_size": summary.get("unreferenced_size") or human_size(unreferenced),
            "images_mb": unused_mb,
            # The headline numbers: what is worth reviewing, and what stays.
            "review_volumes_bytes": review, "review_volumes_size": human_size(review),
            "kept_bytes": kept, "kept_size": human_size(kept),
            "review_size": human_size(review + unused_mb * 1_000_000)}


def render_text(p: Item) -> str:
    if "volumes" not in p:
        return f"Disk review unavailable: {p.get('error')}"
    s, im = p["volumes"]["summary"], p["images"]
    lines = [f"Disk in {p.get('env_name')}: {s.get('total', 0)} volumes ({s.get('total_size', '0 B')}), "
             f"{s.get('unreferenced_count', 0)} unreferenced ({s.get('unreferenced_size', '0 B')}); "
             f"{im['unused']} of {im['total']} images unused ({im['unused_mb']} MB)"]
    if p.get("error"):
        lines.append(f"Partial data: {p['error']}")
    r = p["reclaimable"]
    kept = f"; {r['kept_size']} more is Arcane's own and kept" if r.get("kept_bytes") else ""
    lines.append(f"Worth reviewing: about {r.get('review_size', '?')} ({r.get('review_volumes_size', r['volumes_size'])} "
                 f"of unused volumes{kept}, {r['images_mb']} MB of unused images; deleted volume data can't be "
                 f"recovered). A full volume prune would remove {r['volumes_size']}.")
    lines.append("Candidates:" if p["candidates"] else "Nothing stands out as a cleanup candidate.")
    for c in p["candidates"]:
        if c["kind"] == "volume":
            head = f"volume {c['title']} ({c['size']}): {c['why']}"
            if c.get("keep_hint"):
                head += f"; {c['keep_hint']}"
        elif c["kind"] == "containers":
            head = c["title"] + ": " + ", ".join(f"{i['name']} ({i['state']})" for i in c["items"])
        else:
            head = f"{c['title']}: {c['why']}"
        run = f" | run: {common.handoff_text(c['handoff'])} [{c['handoff']['approval']}]" if c.get("handoff") else ""
        lines.append(f"- {head}{run}")
        if c.get("warning"):
            lines.append(f"  Warning: {c['warning']}")
    lines.append("Other options, safest first (each asks before it runs):")
    for h in p["handoffs"]:
        lines.append(f"- {h['label']}: {common.handoff_text(h)}")
        if h.get("warning"):
            lines.append(f"  Warning: {h['warning']}")
    protected = [v["name"] for v in p["volumes"]["named"] if v.get("protected")]
    if protected:
        lines.append(f"Not offered for cleanup (Arcane's own): {', '.join(protected)}")
    u = p.get("usage")
    if u:
        if u.get("ok"):
            who = ", ".join(u["in_use_by"]) or "nothing listed"
            lines.append(f"Volume {u['volume']} is used by: {who}")
        else:
            lines.append(f"Volume {u['volume']}: could not check usage ({u['error']})")
    if p.get("truncated"):
        lines.append("Some items were cut to fit the output limit.")
    return "\n".join(lines)
