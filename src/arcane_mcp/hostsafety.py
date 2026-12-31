"""Settings that give a container control of its Docker host.

Shared by the ``arcane_run`` flag checks (``containers create|edit`` and the like) and the compose lint used by
``arcane_project_compose`` and ``arcane_project_create``. The list is deliberately short: it covers
settings that hand a container root on the host or control of Docker itself, not every setting that
widens a container's reach. Ordinary bind mounts (appdata folders, media shares, ``/etc/localtime``),
``network_mode: host`` and passthrough of devices such as GPUs or USB adapters are left alone, because homelab
stacks use them every day. Raw disk and memory devices are refused, and so are host paths a compose file reads
from in other ways (secret/config ``file:``, ``env_file``, build contexts) when they are system paths.

Relative paths are resolved from the project directory on the host, so one that climbs out of it with ``..`` (and
can reach ``/``) is refused. Variable syntax this module can't resolve makes the setting count as dangerous.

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
# Host devices that expose raw disks or memory (read or rewrite the host's filesystems). GPUs, serial/USB
# adapters and the like stay allowed.
_DISK_DEVICE = re.compile(
    r"^/dev/(?:sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d|mmcblk\d|dm-\d|md\d|loop\d|nbd\d|zd\d|rbd\d|mapper(?:/|$)|"
    r"disk(?:/|$)|block(?:/|$)|mem$|kmem$|port$)"
)
# device_cgroup_rules that allow block devices (`b ...`) or every device (`a ...`).
_CGROUP_ALL_OR_BLOCK = re.compile(r"^\s*[ab]\b")
_UNCONFINED = re.compile(r"(?i)^(?:seccomp|apparmor|systempaths)[=:]unconfined$|^label[=:]disable$")
_TRUE = {"true", "yes", "on", "1", "y"}

# ${VAR}, ${VAR:-x}, ${VAR-x}, ${VAR:?msg}, ${VAR?msg}, ${VAR:+x}, ${VAR+x} and $VAR. The operand may not
# contain `$`, `{` or `}`, so nested references are expanded innermost first (see ``interpolate``).
_VAR = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?+])([^${}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_ESCAPED_DOLLAR = "\x00"  # stands in for `$$` while expanding; compose content never holds NUL
_MAX_NESTING = 10


def interpolate(value: str, env: Mapping[str, str] | None = None) -> str | None:
    """Expand compose-style variables with ``env`` and defaults.

    Returns None when the result can't be known: a variable the server doesn't know (other than one with a
    ``-`` default), an alternate value (``+``) of an unknown variable, or any ``$`` syntax left over that this
    function doesn't understand. Failing closed matters: a setting it can't read is treated as dangerous.
    """
    env = env or {}
    unknown = False

    def sub(m: re.Match[str]) -> str:
        nonlocal unknown
        if m.group(1) is None:  # bare $VAR
            name, op, operand = m.group(4), None, ""
        else:
            name, op, operand = m.group(1), m.group(2), m.group(3) or ""
        known = name in env
        current = env.get(name)
        is_set = known and current is not None
        non_empty = is_set and current != ""
        if op is None:
            if is_set:
                return current or ""
        elif op == ":-":
            return current if non_empty else operand
        elif op == "-":
            return current if is_set else operand
        elif op == ":?":
            if non_empty:
                return current or ""
        elif op == "?":
            if is_set:
                return current or ""
        elif op == ":+":
            if known:
                return operand if non_empty else ""
        elif op == "+":
            if known:
                return operand if is_set else ""
        unknown = True
        return ""

    out = value.replace("$$", _ESCAPED_DOLLAR)
    for _ in range(_MAX_NESTING):
        expanded = _VAR.sub(sub, out)
        if expanded == out:
            break
        out = expanded
    if unknown or "$" in out:
        return None
    return out.replace(_ESCAPED_DOLLAR, "$")


def _norm(path: str) -> str:
    path = path.strip()
    if path.startswith("~"):
        rest = posixpath.normpath(path[1:]) if path[1:] else ""
        return "~" + (rest if rest not in (".", "/") else "")
    path = re.sub(r"/+", "/", path)
    norm = posixpath.normpath(path)
    return "/" if norm in ("/", "//") else norm.rstrip("/") or "/"


def _is_host_path(source: str) -> bool:
    """Whether a volume source is a host path rather than a named volume (names can't hold `/` or start with `.`)."""
    return source.startswith(("/", "~", ".")) or "/" in source


def dangerous_mount(source: str) -> str | None:
    """Why mounting host path ``source`` is refused, or None. ``source`` is already interpolated."""
    source = (source or "").strip()
    if not source or not _is_host_path(source):
        return None  # a named volume
    if not source.startswith(("/", "~")):
        # Relative to the project directory on the host; `..` can climb out of it, up to `/`.
        rel = posixpath.normpath(source)
        if rel == ".." or rel.startswith("../"):
            return f"mounts {source}, a path outside the project directory"
        if _SOCKET.search(rel):
            return f"mounts the socket {rel}"
        return None
    path = _norm(source)
    if _SOCKET.search(path):
        return f"mounts the socket {path}"
    if path in DANGEROUS_PATHS:
        return f"mounts the host path {path}"
    for tree in DANGEROUS_TREES:
        if path == tree or path.startswith(tree + "/"):
            return f"mounts the host path {path}"
    return None


def dangerous_device(entry: str) -> str | None:
    """Why passing host device ``entry`` (``HOST[:CONTAINER[:PERMS]]``) through is refused, or None."""
    host = _norm(entry.split(":", 1)[0]) if entry.strip().startswith("/") else entry.strip()
    if _DISK_DEVICE.match(host):
        return f"passes through the host device {host}"
    return None


def dangerous_cap(cap: str) -> bool:
    return cap.strip().upper().removeprefix("CAP_") in DANGEROUS_CAPS


def unconfined(option: str) -> bool:
    """Whether a security option turns off seccomp, AppArmor, masked system paths or SELinux labels."""
    return bool(_UNCONFINED.match(option.strip()))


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


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _check_host_file(risks: list[str], where: str, raw: Any, env: Mapping[str, str] | None) -> None:
    """Add a risk when a host path the compose file reads from (secret/config file, env_file, build context) is
    a system path, climbs out of the project directory, or can't be resolved."""
    if raw is None:
        return
    resolved = _str(raw, env)
    if resolved is None:
        risks.append(f"{where} {raw} depends on a variable the server can't check")
        return
    reason = dangerous_mount(resolved)
    if reason:
        risks.append(f"{where} reads {reason.removeprefix('mounts ')}")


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
        for entry in _as_list(svc.get("devices")):
            raw = entry.get("source") if isinstance(entry, dict) else entry
            resolved = _str(raw, env)
            if resolved is None:
                risks.append(f"{where}: device {raw} depends on a variable the server can't check")
                continue
            reason = dangerous_device(resolved)
            if reason:
                risks.append(f"{where}: {reason}")
        for rule in _as_list(svc.get("device_cgroup_rules")):
            resolved = _str(rule, env)
            if resolved is None or _CGROUP_ALL_OR_BLOCK.match(resolved):
                risks.append(f"{where}: device_cgroup_rules {rule}")
        for entry in _as_list(svc.get("env_file")):
            raw = entry.get("path") if isinstance(entry, dict) else entry
            _check_host_file(risks, f"{where}: env_file", raw, env)
        build = svc.get("build")
        if isinstance(build, (str, dict)):
            contexts = [build] if isinstance(build, str) else [build.get("context")]
            if isinstance(build, dict) and isinstance(build.get("additional_contexts"), dict):
                contexts += list(build["additional_contexts"].values())
            elif isinstance(build, dict) and isinstance(build.get("additional_contexts"), list):
                contexts += [str(c).split("=", 1)[-1] for c in build["additional_contexts"]]
            for ctx in contexts:
                if ctx is not None:
                    _check_host_file(risks, f"{where}: build context", ctx, env)
    # `extends` within the same file copies the base service's settings, host-level ones included.
    for _ in range(len(services)):
        flagged = {r.split(":", 1)[0].removeprefix("service ") for r in risks if r.startswith("service ")}
        added = False
        for name, svc in services.items():
            ext = svc.get("extends") if isinstance(svc, dict) else None
            base = ext if isinstance(ext, str) else ext.get("service") if isinstance(ext, dict) else None
            if base in flagged and name not in flagged:
                risks.append(f"service {name}: extends service {base}, which has host-level settings")
                added = True
        if not added:
            break
    # Top-level secrets and configs with `file:` are bind-mounted from the host into the services that use them.
    for section in ("secrets", "configs"):
        entries = doc.get(section) if isinstance(doc.get(section), dict) else {}
        for name, spec in entries.items():
            if isinstance(spec, dict) and spec.get("file") is not None:
                _check_host_file(risks, f"{section[:-1]} {name}: file", spec.get("file"), env)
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
