"""Vulnerability review: which images carry critical/high CVEs, running ones first, and per-image CVEs.

Fed by ``images vulnerabilities summary``, ``images list --all``, ``containers list --all`` and ``jobs list``
(for the scan job's last run); with
``image=<ref>`` also ``images vulnerabilities image <ref> --severity critical,high --all``. The summary
payload has no captured sample, so it is read defensively. Scan, update and ignore commands are
display-only hand-offs.
"""

from __future__ import annotations

import re
from typing import Any

from .. import policy
from ..cli import CliRunner
from . import _common as common
from ._common import MAX_ROWS, Item, _items

SUMMARY_KEYS = ("critical", "high", "medium", "low", "total", "scanned", "notScanned")
_IMAGE = re.compile(r"^[\w./:@-]+$")
MAX_IMAGE_CHARS = 256
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
MAX_UPDATE_HANDOFFS = 3
SCAN_JOB_ID = "vulnerability-scan"
# Trivy can't fetch its vulnerability database (usually registry rate limiting on the DB artifact).
_TRIVY_DB = re.compile(r"failed to download vulnerability DB|DB error|OCI artifact error|toomanyrequests|"
                       r"rate limit", re.I)
TRIVY_DB_HINT = ("Trivy could not download its vulnerability database, usually because the registry that serves "
                 "it is rate limiting. In the Arcane UI (Settings > Security) switch 'Trivy DB Registry' between "
                 "ghcr.io and docker.io, or point 'Trivy Server URL' at a Trivy server, then rescan.")


def scan_failure_cause(text: Any) -> str | None:
    """``"trivy_db_download"`` when a scan error says Trivy couldn't fetch its DB; otherwise None."""
    return "trivy_db_download" if isinstance(text, str) and _TRIVY_DB.search(text) else None


def scan_job(result: Item) -> Item | None:
    """The vulnerability-scan job's last run, when it didn't succeed (``jobs list`` compact shape)."""
    data = result.get("data")
    for job in (data.get("jobs") if isinstance(data, dict) else None) or []:
        if not (isinstance(job, dict) and job.get("id") == SCAN_JOB_ID):
            continue
        last = job.get("lastRun") if isinstance(job.get("lastRun"), dict) else {}
        if str(last.get("status") or "").lower() not in ("partial", "failed"):
            return None
        failures = [f for f in last.get("failures") or [] if isinstance(f, dict)]
        texts = [last.get("message"), *(f.get("message") for f in failures)]
        out: Item = {"name": job.get("name") or SCAN_JOB_ID, "status": last["status"],
                     "message": last.get("message"), "finishedAt": last.get("finishedAt"),
                     "failures": failures}
        if any(scan_failure_cause(t) for t in texts):
            out["cause"] = "trivy_db_download"
        return {k: v for k, v in out.items() if v not in (None, "", [])}
    return None


def check_image(image: str) -> str | None:
    if not isinstance(image, str) or not image or len(image) > MAX_IMAGE_CHARS or not _IMAGE.match(image):
        return f"image must be an image reference of at most {MAX_IMAGE_CHARS} characters (letters, digits, . _ / : @ -)"
    return None


def _summary(result: Item) -> Item:
    """Pick the known keys from wherever they sit in the summary payload (flat, under ``data`` or one level down)."""
    data = result.get("data")
    found: Item = {}

    def scan(obj: Any, depth: int) -> None:
        if not isinstance(obj, dict) or depth > 2:
            return
        for key in SUMMARY_KEYS:
            if key not in found and isinstance(obj.get(key), (int, float)) and not isinstance(obj.get(key), bool):
                found[key] = obj[key]
        for value in obj.values():
            scan(value, depth + 1)

    scan(data, 0)
    return found


def _names(values: Any) -> list[str]:
    return [str(v).lstrip("/") for v in values or [] if isinstance(v, str)]


def _row(image: Item, running_names: set[str], running_images: set[str]) -> Item:
    tags = [t for t in image.get("tags") or [] if isinstance(t, str)]
    used_by = _names(image.get("usedBy"))
    vulns = image.get("vulns") or {}
    row: Item = {"image": tags[0] if tags else str(image.get("id") or "?"), "tags": tags,
                 "critical": int(vulns.get("critical") or 0), "high": int(vulns.get("high") or 0),
                 "running": bool(set(used_by) & running_names or set(tags) & running_images),
                 "usedBy": used_by, "hasUpdate": bool(image.get("hasUpdate"))}
    if image.get("scanStatus"):
        row["scanStatus"] = image["scanStatus"]
        if image.get("scanError"):
            row["scanError"] = image["scanError"]
            if scan_failure_cause(image["scanError"]):
                row["scanCause"] = "trivy_db_download"
    return row


def _scanned(image: Item) -> bool:
    """A completed scan: the image has findings counts and its latest scan didn't fail."""
    return "vulns" in image and image.get("scanStatus") != "failed"


def _find(images: list[Item], ref: str) -> Item | None:
    for i in images:
        if ref in (i.get("tags") or []) or (i.get("id") and str(i["id"]).startswith(ref)):
            return i
    return None


def collect(runner: CliRunner, env_id: str | None = None, image: str | None = None,
            project: str | None = None, container: str | None = None) -> Item:
    located = None
    if env_id in (None, "") and (project or container) and not image:
        try:
            located = common.find_home(runner, lambda ps, cs: common.name_hits(common.NameFilter(project, container),
                                                                               ps, cs))
        except policy.PolicyError:
            located = None  # the filter is reported below
        if located and located.get("found"):
            env_id = located["env_id"]
    payload, env = common.envelope(runner, env_id)
    if env is None:
        return payload
    if located:
        payload["located"] = located
    try:
        names = common.NameFilter(project, container)
    except policy.PolicyError as exc:
        return common.failure(payload, str(exc))
    if names:
        payload["filter"] = names.as_dict()
    if image:
        bad = check_image(image)
        if bad:
            return common.failure(payload, bad)

    summary_r = common.run_ro(runner, ["images", "vulnerabilities", "summary"], env)
    images_r = common.run_ro(runner, ["images", "list", "--all"], env)
    containers_r = common.run_ro(runner, ["containers", "list", "--all"], env)
    jobs_r = common.run_ro(runner, ["jobs", "list"], env)
    errors = [common.error_of(r) for r in (images_r, containers_r) if not r.get("ok")]
    warnings = [] if summary_r.get("ok") else [f"vulnerability summary unavailable: {common.error_of(summary_r)}"]

    containers = _items(containers_r)
    running = [c for c in containers if c.get("state") == "running"]
    running_names = {str(c.get("name")) for c in running if c.get("name")}
    running_images = {str(c.get("image")) for c in running if c.get("image")}
    images = _items(images_r)
    if names:
        # Only the images that the matching containers (running or not) use.
        mine = [c for c in containers if names.container_ok(c.get("name"), c.get("project"))]
        mine_names = {str(c.get("name")).lstrip("/") for c in mine if c.get("name")}
        mine_images = {str(c.get("image")) for c in mine if c.get("image")}
        images = [i for i in images if set(_names(i.get("usedBy"))) & mine_names
                  or {t for t in i.get("tags") or [] if isinstance(t, str)} & mine_images]

    rows = [_row(i, running_names, running_images) for i in images]
    # Which projects use each image (by its containers), so the board can group and filter by project.
    project_of = {str(c.get("name")).lstrip("/"): str(c["project"]) for c in containers if c.get("name") and c.get("project")}
    image_projects: dict[str, set[str]] = {}
    for c in containers:
        if c.get("image") and c.get("project"):
            image_projects.setdefault(str(c["image"]), set()).add(str(c["project"]))
    for r in rows:
        found = {project_of[n] for n in r["usedBy"] if n in project_of}
        for t in r["tags"]:
            found |= image_projects.get(t, set())
        if found:
            r["projects"] = sorted(found, key=str.lower)
    scanned = [(i, r) for i, r in zip(images, rows) if _scanned(i)]
    affected = [r for _, r in scanned if r["critical"] or r["high"]]
    # Images without a completed scan are listed, not left out: failed scans first, then running ones.
    unscanned = [r for i, r in zip(images, rows) if not _scanned(i)]
    unscanned.sort(key=lambda r: (r.get("scanStatus") != "failed", not r["running"], r["image"].lower()))
    affected.sort(key=lambda r: (not r["running"], -r["critical"], -r["high"], r["image"].lower()))
    # Arcane's scan summary covers the whole environment, so a filtered board leaves it out.
    summary = _summary(summary_r) if summary_r.get("ok") and not names else {}
    payload.update(
        summary=summary,
        totals={"critical": sum(r["critical"] for r in rows), "high": sum(r["high"] for r in rows)},
        # The headline: findings in images that something is running right now.
        running_totals={"critical": sum(r["critical"] for r in rows if r["running"]),
                        "high": sum(r["high"] for r in rows if r["running"])},
        images=affected[:MAX_ROWS],
        not_scanned=[{k: r[k] for k in ("image", "running", "usedBy", "scanStatus", "scanError", "scanCause") if k in r}
                     for r in unscanned[:MAX_ROWS]],
        counts={"images": len(images), "affected": len(affected), "running_affected": sum(1 for r in affected if r["running"]),
                "not_scanned": len(images) - len(scanned), "clean": len(scanned) - len(affected),
                "scan_failed": sum(1 for r in rows if r.get("scanStatus") == "failed")},
    )
    job = scan_job(jobs_r) if jobs_r.get("ok") else None
    if job:
        payload["scan_job"] = job
    if (job and job.get("cause")) or any(r.get("scanCause") for r in rows):
        payload["scan_hint"] = TRIVY_DB_HINT
    if warnings:
        payload["warnings"] = warnings
    if len(affected) > MAX_ROWS or any(r.get("truncated") for r in (images_r, containers_r)):
        payload["truncated"] = True

    if image:
        _drilldown(runner, payload, env, image, _find(images, image), rows, images)
    if errors:
        payload.update(ok=False, error="; ".join(errors))
    return payload


def _drilldown(runner: CliRunner, payload: Item, env: str, ref: str, found: Item | None, rows: list[Item],
               images: list[Item]) -> None:
    res = common.run_ro(runner, ["images", "vulnerabilities", "image", ref, "--severity", "critical,high", "--all"], env)
    payload["image"] = ref
    if not res.get("ok"):
        payload["image_error"] = common.error_of(res)
        return
    cves = []
    for v in _items(res):
        cves.append({k: v[k] for k in ("id", "severity", "package", "installed", "fixed", "cvss", "title") if v.get(k) not in (None, "")})
    cves.sort(key=lambda c: (SEVERITY_ORDER.get(str(c.get("severity", "")).lower(), 9), -(c.get("cvss") or 0), c.get("id", "")))
    payload["cves_total"] = len(cves)
    payload["cves"] = cves[:MAX_ROWS]
    payload["fixable"] = sum(1 for c in cves if c.get("fixed"))
    if len(cves) > MAX_ROWS or res.get("truncated"):
        payload["truncated"] = True

    row = rows[images.index(found)] if found is not None else None
    handoffs = [common.handoff(f"Scan {ref}", ["images", "vulnerabilities", "scan", ref], env)]
    if row and row["hasUpdate"]:
        for name in row["usedBy"][:MAX_UPDATE_HANDOFFS]:
            handoffs.append(common.handoff(f"Update {name}", ["containers", "update", name], env,
                                           self_target=common.is_self_container(runner.settings, name)))
    top = cves[0] if cves else {}
    handoffs.append(common.handoff(
        f"Ignore {top.get('id', '<cve-id>')} (template; needs your reason)",
        ["images", "vulnerabilities", "ignore", top.get("id", "<cve-id>"), "--image", ref,
         "--package", top.get("package", "<package>"), "--version", top.get("installed", "<version>"),
         "--reason", "<your reason>"], env, needs_input=True))
    payload["handoffs"] = handoffs


def render_text(p: Item) -> str:
    if "counts" not in p:
        return f"Vulnerability review unavailable: {p.get('error')}"
    s, c, t = p["summary"], p["counts"], p["totals"]
    crit, high = s.get("critical", t["critical"]), s.get("high", t["high"])
    rt = p.get("running_totals") or {}
    lines = [f"Vulnerabilities in {p.get('env_name')}: running images have {rt.get('critical', '?')} critical, "
             f"{rt.get('high', '?')} high ({c['running_affected']} images); all images: {crit} critical, {high} high, "
             f"{c['affected']} of {c['images']} affected, {c['not_scanned']} not scanned"
             + (f" ({c['scan_failed']} failed)" if c.get("scan_failed") else "")]
    if common.filter_line(p):
        lines.append(common.filter_line(p))
    lines += common.located_lines(p)
    if p.get("error"):
        lines.append(f"Partial data: {p['error']}")
    for w in p.get("warnings") or []:
        lines.append(f"Note: {w}")
    job = p.get("scan_job")
    if job:
        lines.append(f"Scan job '{job['name']}' last run {job['status']}: {job.get('message') or 'no message'}")
    if p.get("scan_hint"):
        lines.append(f"Cause: {p['scan_hint']}")
    if "image" in p:
        lines.append("")
        if p.get("image_error"):
            lines.append(f"{p['image']}: could not list CVEs ({p['image_error']})")
        else:
            lines.append(f"{p['image']}: {p['cves_total']} critical/high CVEs, {p['fixable']} with a fix")
            for v in p["cves"]:
                fixed = f" -> {v['fixed']}" if v.get("fixed") else " (no fix)"
                lines.append(f"- {v.get('id')} {v.get('severity')} {v.get('package')} {v.get('installed', '?')}{fixed}")
            for h in p.get("handoffs") or []:
                lines.append(f"{h['label']} [{h['approval']}]: {common.handoff_text(h)}")
    else:
        lines.append("Top images (critical/high, running first):")
        for r in p["images"][:10]:
            who = f" {'running' if r['running'] else 'unused'}" + (f"-by {', '.join(r['usedBy'])}" if r["usedBy"] else "")
            lines.append(f"- {r['image']} {r['critical']}C/{r['high']}H{who}{' update available' if r['hasUpdate'] else ''}")
        lines += common.more_line(c["affected"], 10)
        if not p["images"]:
            lines.append("- none")
        if p.get("not_scanned"):
            lines.append("Not scanned (these findings are unknown, not zero):")
            for r in p["not_scanned"][:10]:
                why = f"scan {r['scanStatus']}" + (f": {r['scanError']}" if r.get("scanError") else "") \
                    if r.get("scanStatus") else "never scanned"
                lines.append(f"- {r['image']} {'running' if r['running'] else 'unused'} ({why})")
            lines += common.more_line(c["not_scanned"], 10)
        lines.append("Drill into one with the image parameter.")
    if p.get("truncated"):
        lines.append("Some items were cut to fit the output limit.")
    return "\n".join(lines)
