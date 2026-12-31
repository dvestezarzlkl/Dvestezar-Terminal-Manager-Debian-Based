"""Read the candidate unattended-update contract without executing target code.

The local scheduler setting and approved release channel select candidates.
The installer runs transactionally from a verified fast-forward release.
"""
from __future__ import annotations

import platform
from pathlib import Path
import re
import subprocess
import sys

from libs.app.hub.release_compatibility import _git, _blob_text, ReleaseCompatibilityError

# A different installer or dependency set gets an independent Python runtime.
RUNTIME_INPUTS = (
    "setup.sh", "venv_install_step.py", "requirements.txt", ".gitmodules",
    "pluginy.jsonc", "libs/app/menus/app_33_sftpmanagr/cifs_reconcile_service.py",
    "venv_run.py", "libs/app/scheduler_state.py", "libs/app/hub/scheduler.py",
    "libs/app/setup_runtime.py", "libs/app/scheduled_runtime.py",
)
_REQUIREMENTS = "requirements.txt"
_PIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*==[A-Za-z0-9][A-Za-z0-9.+!_-]*")
_DISTROS = frozenset({"ubuntu", "debian"})


class ScheduledCompatibilityError(RuntimeError):
    """Candidate cannot be safely installed unattended."""


def _requirements(root: Path, target: str) -> str:
    listing = _git(root, "ls-tree", "--full-tree", target, "--", _REQUIREMENTS).decode("ascii").strip()
    meta, name = listing.split("\t")
    mode, kind, blob = meta.split()
    if name != _REQUIREMENTS or mode != "100644" or kind != "blob" or not re.fullmatch(r"[0-9a-f]{40}", blob):
        raise ScheduledCompatibilityError("Invalid target requirements manifest.")
    content, _ = _blob_text(root, blob, 65536)
    lines = [line.strip() for line in content.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not lines or any(not _PIN.fullmatch(line) for line in lines):
        raise ScheduledCompatibilityError("Target requirements must use exact package pins.")
    names = {re.sub(r"[-_.]+", "-", line.split("==")[0].lower()) for line in lines}
    if len(names) != len(lines):
        raise ScheduledCompatibilityError("Target requirements contain duplicate packages.")
    return "\n".join(lines) + "\n"


def verify_scheduled_target(root: Path, *, before: str, target: str) -> str | None:
    """Return the validated requirements manifest when a new venv is needed."""
    if not all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (before, target)):
        raise ScheduledCompatibilityError("Invalid release SHA.")
    try:
        distro = platform.freedesktop_os_release()
        if distro.get("ID") not in _DISTROS:
            raise ScheduledCompatibilityError("OS is not a supported Debian-family distribution.")
        if sys.version_info[:2] < (3, 10) or sys.prefix == sys.base_prefix:
            raise ScheduledCompatibilityError("A working Python 3.10+ virtual environment is required.")
        changed = set(_git(root, "diff", "--name-only", "-z", before, target,
                           "--", *RUNTIME_INPUTS).decode("utf-8").split("\0")) - {""}
        if not changed:
            return None
        # A release cannot redirect an existing client's source of executable
        # code. Check the trusted identities, not whitespace or branch hints.
        if ".gitmodules" in changed:
            def bindings(commit: str) -> set[bytes]:
                return set(_git(root, "config", "--blob", f"{commit}:.gitmodules",
                                "--get-regexp", r"^submodule\..*\.(url|path)$").splitlines())
            if bindings(before) != bindings(target):
                raise ScheduledCompatibilityError("Untrusted submodule source change.")
        for path in changed - {_REQUIREMENTS}:
            listing = _git(root, "ls-tree", target, "--", path)
            if not listing.startswith((b"100644 blob ", b"100755 blob ")):
                raise ScheduledCompatibilityError("Invalid runtime input.")
        if changed & {"setup.sh", "venv_install_step.py", "libs/app/setup_runtime.py",
                      "libs/app/scheduled_runtime.py", _REQUIREMENTS}:
            pins = _requirements(root, target)
            if changed == {_REQUIREMENTS} and _git(root, "ls-tree", before, "--", _REQUIREMENTS):
                if pins == _requirements(root, before):
                    return None
            return pins
        return None
    except ScheduledCompatibilityError:
        raise
    except (OSError, ValueError, UnicodeError, TypeError, ReleaseCompatibilityError, subprocess.SubprocessError) as exc:
        raise ScheduledCompatibilityError("Cannot verify unattended release compatibility.") from exc
