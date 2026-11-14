"""Settings that give a container control of its Docker host.

Shared by the ``arcane_run`` flag checks (``containers create``) and the compose lint used by
``arcane_project_compose`` and ``arcane_project_create``. The list is deliberately short: it covers
settings that hand a container root on the host or control of Docker itself, not every setting that
widens a container's reach. Ordinary bind mounts (appdata folders, media shares, ``/etc/localtime``),
``network_mode: host`` and device passthrough are left alone, because homelab stacks use them every day.

Limits: a bind mount of a harmless-looking path that is a symlink to ``/`` on the host can't be
detected here, and compose values that come from the project's ``.env`` are only resolved when the
server knows them.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping
from typing import Any

# Host paths that may not be mounted at all, or (TREES) with anything below them.
DANGEROUS_PATHS = frozenset({
    "/", "/etc", "/root", "/boot", "/home", "/usr", "/bin", "/sbin", "/lib", "/lib64",
    "/var", "/var/lib", "/run", "/var/run", "/dev", "/proc", "/sys",
    "/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/group", "/etc/sudoers", "/etc/crontab",
    "~",
})
DANGEROUS_TREES = (
    "/proc", "/sys", "/root", "/boot", "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers",
    "/etc/docker", "/etc/ssh", "/etc/sudoers.d", "/etc/cron.d", "/etc/systemd", "/run/docker", "/run/containerd",
    "/var/run/docker", "/var/run/containerd", "/run/podman", "/var/run/podman", "~/.ssh", "~/.docker",
)
# Any unix socket: the Docker, Podman, containerd or CRI-O API (or another daemon's) behind a bind mount.
_SOCKET = re.compile(r"\.sock$")

# Capabilities that amount to root on the host (or escaping the container) when added.
DANGEROUS_CAPS = frozenset({
    "ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "SYS_BOOT", "DAC_READ_SEARCH", "BPF",
})
_UNCONFINED = re.compile(r"(?i)^(?:seccomp|apparmor|systempaths)[=:]unconfined$|^label[=:]disable$")
_TRUE = {"true", "yes", "on", "1", "y"}

# ${VAR}, ${VAR:-default}, ${VAR-default}, ${VAR:?msg}, ${VAR?msg}, $VAR; `$$` is a literal dollar.
_VAR = re.compile(r"\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")

def interpolate(value: str, env: Mapping[str, str] | None = None) -> str | None:
    """Expand compose-style variables with ``env`` and defaults; None if any variable is unknown."""
    env = env or {}
    unknown = False

    def sub(m: re.Match[str]) -> str:
        nonlocal unknown
        if m.group(0) == "$$":
            return "$"
        if m.group(1) is None:  # bare $VAR
            name, op, default = m.group(4), None, None
        else:
            name, op, default = m.group(1), m.group(2), m.group(3)
        current = env.get(name)
        if current is not None and not (op and op.startswith(":") and current == ""):
            return current
        if op in (":-", "-"):
            return default or ""
        unknown = True
        return ""

    out = _VAR.sub(sub, value)
    return None if unknown else out


def _norm(path: str) -> str:
    path = path.strip()
    if path.startswith("~"):
        rest = posixpath.normpath(path[1:]) if path[1:] else ""
        return "~" + (rest if rest not in (".", "/") else "")
    path = re.sub(r"/+", "/", path)
    norm = posixpath.normpath(path)
    return "/" if norm in ("/", "//") else norm.rstrip("/") or "/"


def dangerous_mount(source: str) -> str | None:
    """Why mounting host path ``source`` is refused, or None. ``source`` is already interpolated."""
    if not source or not (source.startswith("/") or source.startswith("~")):
        return None  # a named volume or a relative path inside the project directory
    path = _norm(source)
    if _SOCKET.search(path):
        return f"mounts the socket {path}"
    if path in DANGEROUS_PATHS:
        return f"mounts the host path {path}"
    for tree in DANGEROUS_TREES:
        if path == tree or path.startswith(tree + "/"):
            return f"mounts the host path {path}"
    return None


def dangerous_cap(cap: str) -> bool:
    return cap.strip().upper().removeprefix("CAP_") in DANGEROUS_CAPS


def _truthy(value: Any, env: Mapping[str, str] | None) -> bool | None:
    """True/False for a boolean setting; None when it depends on an unknown variable."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        resolved = interpolate(value, env)
        return None if resolved is None else resolved.strip().lower() in _TRUE
    return bool(value)


def _str(value: Any, env: Mapping[str, str] | None) -> str | None:
    if value is None:
        return None
    return interpolate(str(value), env)


def _short_source(entry: str) -> str:
    """The source part of a short-syntax volume (``SRC:DST[:MODE]``), skipping colons inside ``${...}``."""
    depth = 0
    for i, ch in enumerate(entry):
        if ch == "{" and entry[i - 1:i] == "$":
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
        elif ch == ":" and not depth:
            return entry[:i]
    return ""  # no colon: an anonymous volume at a container path


def _volume_source(entry: Any, env: Mapping[str, str] | None) -> tuple[str | None, bool]:
    """Host source of a service volume entry, and whether it couldn't be resolved."""
    if isinstance(entry, str):
        raw = _short_source(entry)
        if not raw:
            return None, False
        src = interpolate(raw, env)
        return src, src is None
    if isinstance(entry, dict):
        if entry.get("type") not in (None, "bind"):
            return None, False
        raw = entry.get("source")
        if raw is None:
            return None, False
        src = interpolate(str(raw), env)
        return src, src is None
    return None, False


def compose_risks(doc: Any, env: Mapping[str, str] | None = None) -> list[str]:
    """Host-takeover settings in a parsed compose document, one stable line each.

    ``env`` holds the variable values the server knows; references it can't resolve in a setting that
    matters are reported too, since the value could be anything.
    """
    risks: list[str] = []
    if not isinstance(doc, dict):
        return risks
    if doc.get("include"):
        risks.append("includes other compose files (their content can't be checked)")
    services = doc.get("services") if isinstance(doc.get("services"), dict) else {}
    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        where = f"service {name}"
        flag = _truthy(svc.get("privileged", False), env)
        if flag is None:
            risks.append(f"{where}: privileged depends on a variable")
        elif flag:
            risks.append(f"{where}: privileged: true")
        for key in ("pid", "userns_mode", "cgroup"):
            value = _str(svc.get(key), env) if key in svc else ""
            if value is None:
                risks.append(f"{where}: {key} depends on a variable")
            elif value and value.strip().lower() == "host":
                risks.append(f"{where}: {key}: host")
        for cap in svc.get("cap_add") or []:
            resolved = _str(cap, env)
            if resolved is None or dangerous_cap(resolved):
                risks.append(f"{where}: cap_add {cap}")
        for opt in svc.get("security_opt") or []:
            resolved = _str(opt, env)
            if resolved is None or _UNCONFINED.match(resolved.strip()):
                risks.append(f"{where}: security_opt {opt}")
        for entry in svc.get("volumes") or []:
            src, unresolved = _volume_source(entry, env)
            if unresolved:
                raw = _short_source(entry) if isinstance(entry, str) else entry.get("source")
                risks.append(f"{where}: volume source {raw} depends on a variable the server can't check")
                continue
            reason = dangerous_mount(src or "")
            if reason:
                risks.append(f"{where}: {reason}")
        extends = svc.get("extends")
        if isinstance(extends, dict) and extends.get("file"):
            risks.append(f"{where}: extends a service from another file (its content can't be checked)")
    volumes = doc.get("volumes") if isinstance(doc.get("volumes"), dict) else {}
    for name, vol in volumes.items():
        opts = vol.get("driver_opts") if isinstance(vol, dict) else None
        if not isinstance(opts, dict) or "bind" not in str(opts.get("o", "")):
            continue
        device = _str(opts.get("device"), env)
        if device is None:
            risks.append(f"volume {name}: bind device depends on a variable the server can't check")
            continue
        reason = dangerous_mount(device)
        if reason:
            risks.append(f"volume {name}: {reason}")
    return risks
