"""Arcane's Scheduled Image Patching: settings, failure causes and deployment states shared by the patch board
and the patch tools.

Arcane (v3.4+) patches fixable OS-package CVEs into a ``<tag>-<suffix>`` image with Copacetic and can then deploy
it, directly or after an approval. arcane-cli has patching commands since v3.6 (``images patch``, ``updater
patches``), but the tools need the full records (states, causes, exact IDs) and set both "After verification" flags in
one request. So this server reads the job through
``jobs list``, the per-agent settings and patch records through ``GET`` on the REST API, and (in the write tools)
only ever sends the few requests that ``ArcaneWriter`` allows.

Everything here is pure: no I/O, so the board, the tools and the tests share one definition of each cause code,
each "After verification" mode and each deployment action.
"""

from __future__ import annotations

import json
import re
from typing import Any

Item = dict[str, Any]

# -- settings ---------------------------------------------------------------------------------------------

JOB_ID = "auto-patch"

# Every patching key of an agent's settings (backend/internal/settings/model.go), with Arcane's default.
SETTING_DEFAULTS: dict[str, str] = {
    "imageAutoPatchEnabled": "false",
    "imageAutoPatchInterval": "0 3 * * *",
    "imageAutoPatchRefresh": "false",
    "imageAutoPatchDeploy": "false",
    "imageAutoPatchApproval": "false",
    "imageAutoPatchSources": "",
    "imageAutoPatchProjects": "{}",
    "imagePatchSuffix": "patched",
    "imagePatchTimeoutSec": "600",
    "imagePatchAllPlatforms": "false",
}
SETTING_KEYS = frozenset(SETTING_DEFAULTS)
# Read with the other settings but written through the job schedules endpoint: Arcane 3.5 refuses a settings
# request that contains it, and 3.4 takes it on both.
SCHEDULE_KEY = "imageAutoPatchInterval"

# "After verification" in the UI is two flags. Writing both from one mode keeps them consistent.
AFTER_VERIFICATION: dict[str, dict[str, str]] = {
    "patch_only": {"imageAutoPatchDeploy": "false"},
    "require_approval": {"imageAutoPatchDeploy": "true", "imageAutoPatchApproval": "true"},
    "deploy_automatically": {"imageAutoPatchDeploy": "true", "imageAutoPatchApproval": "false"},
}
AFTER_VERIFICATION_LABELS = {
    "patch_only": "Patch only",
    "require_approval": "Require approval",
    "deploy_automatically": "Deploy automatically",
}
PROJECT_POLICIES = ("automatic", "approval", "disabled")


def _bool(value: Any) -> bool:
    return str(value).strip().lower() in {"true", "1", "yes", "on"}


def after_verification(values: dict[str, str]) -> str:
    """The UI's "After verification" mode for an agent's patching settings."""
    if not _bool(values.get("imageAutoPatchDeploy", "false")):
        return "patch_only"
    return "require_approval" if _bool(values.get("imageAutoPatchApproval", "false")) else "deploy_automatically"


def setting_values(snapshot: Any) -> tuple[dict[str, str], list[str]]:
    """``({key: value}, locked_keys)`` for the patching keys of a settings snapshot (``GET .../settings``).

    Missing keys get Arcane's default. ``locked_keys`` are the ones set by an environment variable or read-only
    mode, which a write can't change.
    """
    entries: list[Any] = []
    if isinstance(snapshot, dict):
        data = snapshot.get("data") if isinstance(snapshot.get("data"), dict) else snapshot
        entries = data.get("settings") if isinstance(data.get("settings"), list) else []
    values = dict(SETTING_DEFAULTS)
    locked: list[str] = []
    for e in entries:
        if not isinstance(e, dict) or e.get("key") not in SETTING_KEYS:
            continue
        values[e["key"]] = "" if e.get("value") is None else str(e["value"])
        if e.get("locked"):
            locked.append(e["key"])
    return values, sorted(locked)


def project_policies(raw: str) -> dict[str, str]:
    """``imageAutoPatchProjects`` as a dict; an unreadable value reads as no overrides."""
    try:
        parsed = json.loads(raw or "{}")
    except ValueError:
        return {}
    if not isinstance(parsed, dict):
        return {}
    return {str(k): str(v) for k, v in parsed.items() if isinstance(k, str) and isinstance(v, str)}


def sources(raw: str) -> list[str]:
    return [s.strip() for s in (raw or "").split(",") if s.strip()]


def describe_settings(values: dict[str, str], locked: list[str] | None = None) -> Item:
    """A compact, decoded view of the patching settings (what the Automations page shows)."""
    try:
        timeout = int(values.get("imagePatchTimeoutSec") or 0)
    except ValueError:
        timeout = None
    out: Item = {
        "enabled": _bool(values.get("imageAutoPatchEnabled")),
        "schedule": values.get("imageAutoPatchInterval") or SETTING_DEFAULTS["imageAutoPatchInterval"],
        "refresh_upstream": _bool(values.get("imageAutoPatchRefresh")),
        "after_verification": after_verification(values),
        "sources": sources(values.get("imageAutoPatchSources", "")),
        "project_policies": project_policies(values.get("imageAutoPatchProjects", "{}")),
        "suffix": values.get("imagePatchSuffix") or SETTING_DEFAULTS["imagePatchSuffix"],
        "timeout_s": timeout,
        "all_platforms": _bool(values.get("imagePatchAllPlatforms")),
    }
    if locked:
        out["locked"] = list(locked)
    return out


# -- failure causes -----------------------------------------------------------------------------------------

# (code, pattern, label, advice, retryable). Order matters: the first match wins. The codes are stable so an
# agent can act on them without parsing messages.
CAUSES: tuple[tuple[str, re.Pattern[str], str, str, bool], ...] = (
    ("containerd_store", re.compile(r"containerd image store|containerd-snapshotter", re.I),
     "Docker's containerd image store is off",
     "Turn on Docker's containerd image store (`\"features\": {\"containerd-snapshotter\": true}` in "
     "daemon.json) on this agent's host; it needs a Docker restart. Nothing can be patched until then.", False),
    ("local_build", re.compile(r"locally built image|no registry source", re.I),
     "Locally built image",
     "There is no registry source to patch from. Rebuild the image to update its packages, or leave it out of "
     "Image sources.", False),
    ("digest_pinned", re.compile(r"no tag found in image reference|@sha256:[0-9a-f]{12,}.*(?:tag|generate)", re.I),
     "Pinned to a digest",
     "A digest-pinned image has no tag to put the patched tag next to. Pin it to a tag, or leave it out of "
     "Image sources.", False),
    ("unsupported_os", re.compile(r"unsupported os ?type|osType \S+ (?:is )?not supported|unsupported distro", re.I),
     "Base image not supported by Copacetic",
     "Copacetic can't patch this base OS (for example wolfi or distroless). Rely on upstream image updates and "
     "leave it out of Image sources.", False),
    ("repo_lag", re.compile(r"lower than required|version .* lower than|no newer version", re.I),
     "Distro packages lag behind the scanner",
     "The distribution's repositories don't have the fixed package yet. Wait: this usually clears by itself "
     "within days.", True),
    ("interrupted", re.compile(r"interrupted before its result|worker is no longer running|context canceled", re.I),
     "Interrupted",
     "The patch was cut off (restart or shutdown). The next scheduled run retries it.", True),
    ("timeout", re.compile(r"exceeded timeout|deadline exceeded|timed out", re.I),
     "Timed out",
     "The patch took longer than the per-image timeout. Raise imagePatchTimeoutSec for large images, or retry "
     "when the host is quieter.", True),
    ("package_manager", re.compile(
        r"(?:apt-get|apt|apk|yum|dnf|tdnf|zypper|microdnf)\b.*(?:exit code|error|failed)|exit code: ?\d+|"
        r"could not resolve|temporary failure|connection (?:refused|reset)|i/o timeout|TLS handshake", re.I),
     "Package manager or network error",
     "The package manager failed inside the build, usually network egress or a mirror. Check the host's "
     "outbound access and retry.", True),
)
OTHER = ("other", "Other error", "No known cause. Read the message; retry once before excluding the image.", True)
CAUSE_ORDER = {c[0]: i for i, c in enumerate(CAUSES)} | {"other": len(CAUSES)}
MAX_MESSAGE_CHARS = 300


def classify(message: Any) -> str:
    """The stable cause code for a patch error message (``"other"`` when nothing matches)."""
    text = message if isinstance(message, str) else ""
    for code, pattern, *_ in CAUSES:
        if pattern.search(text):
            return code
    return "other"


def cause_info(code: str) -> Item:
    for c, _, label, advice, retryable in CAUSES:
        if c == code:
            return {"cause": c, "label": label, "advice": advice, "retryable": retryable}
    return {"cause": OTHER[0], "label": OTHER[1], "advice": OTHER[2], "retryable": OTHER[3]}


def clip(text: Any, limit: int = MAX_MESSAGE_CHARS) -> str | None:
    if not isinstance(text, str) or not text.strip():
        return None
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


def group_failures(failures: list[Item], max_images: int = 25) -> list[Item]:
    """``[{cause, label, advice, retryable, count, images, example}]`` from ``[{image, message}]``.

    Groups come in a fixed order (host problems first, then what needs an exclusion, then what clears by itself),
    so the same failures always produce the same answer.
    """
    groups: dict[str, Item] = {}
    for f in failures:
        code = classify(f.get("message"))
        g = groups.setdefault(code, {**cause_info(code), "count": 0, "images": [], "example": None})
        g["count"] += 1
        image = f.get("image")
        if image and image not in g["images"] and len(g["images"]) < max_images:
            g["images"].append(image)
        if g["example"] is None:
            g["example"] = clip(f.get("message"))
    out = sorted(groups.values(), key=lambda g: CAUSE_ORDER.get(g["cause"], 99))
    for g in out:
        if g["count"] > len(g["images"]):
            g["more_images"] = g["count"] - len(g["images"])
        if g["example"] is None:
            del g["example"]
    return out


# -- deployments ---------------------------------------------------------------------------------------------

DEPLOYMENT_ACTIONS = ("approve", "reject", "rollback")
# Board order: what waits on a decision first, then what went wrong, then the rest.
DEPLOYMENT_ORDER = {"pending": 0, "failed": 1, "deployed": 2, "rejected": 3, "rolled_back": 4}


def deployment_actions(row: Item) -> list[str]:
    """The decisions Arcane accepts for a deployment in its current state (updater/children/patch/deployment.go).

    ``approve`` on a failed row is Arcane's manual retry. Arcane re-checks the workload when the decision is
    sent, so this is what *may* apply, not a promise.
    """
    status = str(row.get("status") or "")
    actions: list[str] = []
    if status in ("pending", "failed"):
        actions.append("approve")
    if status == "pending":
        actions.append("reject")
    if status in ("deployed", "failed") and row.get("rollbackRef"):
        actions.append("rollback")
    return actions


def deployment_row(row: Item) -> Item:
    out: Item = {
        "id": row.get("id"),
        "workload": row.get("workload"),
        "status": row.get("status"),
        "previous": row.get("previousRef"),
        "target": row.get("patchedRef"),
        "source": row.get("sourceRef"),
        "patch_id": row.get("patchId"),
        "actions": deployment_actions(row),
    }
    if row.get("rollbackRef"):
        out["rollback_ref"] = row["rollbackRef"]
    if row.get("error"):
        out["error"] = clip(row["error"])
    return {k: v for k, v in out.items() if v not in (None, "")}


def sort_deployments(rows: list[Item]) -> list[Item]:
    return sorted(rows, key=lambda r: (DEPLOYMENT_ORDER.get(str(r.get("status")), 9), str(r.get("workload") or "")))


# -- job ------------------------------------------------------------------------------------------------------

_COUNT = re.compile(r"(\d+)\s+(patched|unchanged|redeployed|failed|skipped|deployed|pending)", re.I)


def run_counts(message: Any) -> Item:
    """``{"patched": 2, "failed": 22, ...}`` from the job's summary ("Image patch completed: 2 patched, ...")."""
    if not isinstance(message, str):
        return {}
    return {m.group(2).lower(): int(m.group(1)) for m in _COUNT.finditer(message)}
