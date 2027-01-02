"""Bounded read-only collection and atomic publication of public telemetry."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time
from typing import TypeAlias

from .models import (CifsMountObservation, CifsObservation, NodeRedCollection,
                     NodeRedObservation, SambaObservation, ServiceObservation, StatusSnapshot)

CACHE_DIR = Path("/var/lib/sysapps-monitoring")
CACHE_FILE = CACHE_DIR / "status.json"
MAX_REPORT_BYTES = 512 * 1024
SECTION_TIMEOUT = 10.0
Section: TypeAlias = SambaObservation | CifsObservation | NodeRedCollection


def unknown_section(name: str, reason: str) -> Section:
    """Use finite error codes; exception messages are never telemetry."""
    if name == "samba":
        return SambaObservation("unknown", ServiceObservation("smbd.service"), error_code=reason)
    if name == "cifs":
        return CifsObservation("unknown", error_code=reason)
    if name == "node_red":
        return NodeRedCollection("unknown", error_code=reason)
    raise ValueError("unsupported collector")


def _decode(name: str, text: str) -> Section:
    """Narrow the private worker wire boundary to the declared dataclasses."""
    if len(text.encode()) > MAX_REPORT_BYTES:
        raise ValueError("collector output too large")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("collector output must be an object")
    if name == "samba":
        data["service"] = ServiceObservation(**data["service"])
        return SambaObservation(**data)
    if name == "cifs":
        data["mounts"] = tuple(CifsMountObservation(**row) for row in data["mounts"])
        return CifsObservation(**data)
    if name == "node_red":
        for row in data["instances"]:
            row["service"] = ServiceObservation(**row["service"])
        data["instances"] = tuple(NodeRedObservation(**row) for row in data["instances"])
        return NodeRedCollection(**data)
    raise ValueError("unsupported collector")


def collect_section(name: str, *, timeout: float = SECTION_TIMEOUT) -> Section:
    """Isolate each reader, including legacy unbounded systemctl/NSS calls.

    A wedged collector cannot block the other collectors or the Zabbix agent.
    Only the process group created here is terminated on its deadline.
    """
    if name not in {"samba", "cifs", "node_red"}:
        raise ValueError("unsupported collector")
    try:
        with subprocess.Popen(
            [sys.executable, "-m", "libs.app.monitoring.collectors", name],
            cwd=Path(__file__).resolve().parents[3],
            env={**os.environ, "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1"},
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, start_new_session=True,
        ) as process:
            try:
                stdout, _ = process.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate()
                return unknown_section(name, "collection_timeout")
            if process.returncode:
                return unknown_section(name, "collection_failed")
        return _decode(name, stdout)
    except (OSError, ValueError, TypeError, KeyError):
        return unknown_section(name, "collection_failed")


def collect_snapshot() -> StatusSnapshot:
    """Observe current state without cfg.load, Hub sync, menu locks or Apply."""
    from libs.app import cfg
    from libs.app.host_identity import read_machine_id

    samba = collect_section("samba")
    cifs = collect_section("cifs")
    node_red = collect_section("node_red")
    assert isinstance(samba, SambaObservation)
    assert isinstance(cifs, CifsObservation)
    assert isinstance(node_red, NodeRedCollection)
    machine_id = read_machine_id(cfg.machineInfo)
    if re.fullmatch(r"[0-9a-f]{32}", machine_id) is None:
        machine_id = ""
    complete = bool(machine_id) and all(row.collection_state == "ok" for row in (samba, cifs, node_red))
    return StatusSnapshot(1, int(time.time()), cfg.VERSION, socket.gethostname(), machine_id,
                          int(complete), samba, cifs, node_red)


def encode_snapshot(snapshot: StatusSnapshot) -> str:
    """Stable JSON with an agent-compatible size bound and no ANSI or NaN."""
    value = json.dumps(snapshot.to_dict(), ensure_ascii=True, separators=(",", ":"), allow_nan=False) + "\n"
    if len(value.encode()) > MAX_REPORT_BYTES:
        raise ValueError("status snapshot exceeds the public size limit")
    return value


def write_cache(snapshot: StatusSnapshot, *, directory: Path = CACHE_DIR) -> None:
    """Publish only sanitized status, never config, behind root-owned parents.

    The non-secret status file is intentionally local-readable (0644). The
    agent needs no sudo, shell command, SysApps configuration or private keys.
    """
    from libs.JBLibs.managed_fs import ensure_managed_directory, ensure_managed_file, inspect_managed_path

    if os.geteuid() != 0:
        raise PermissionError("status cache requires root")
    info = inspect_managed_path(directory)
    if info.kind != "missing" and (info.kind != "directory" or info.uid != 0
                                    or info.mode is None or info.mode & 0o022):
        raise ValueError("unsafe monitoring cache directory")
    ensure_managed_directory(directory, mode=0o755, uid=0, gid=0)
    ensure_managed_file(directory / CACHE_FILE.name, encode_snapshot(snapshot).encode(),
                        mode=0o644, uid=0, gid=0, max_file_bytes=MAX_REPORT_BYTES)
