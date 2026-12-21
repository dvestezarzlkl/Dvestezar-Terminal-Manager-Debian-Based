"""Read the candidate unattended-update contract without executing target code.

The local scheduler setting and approved release channel select candidates.
Only pinned dependency changes with unchanged bootstrap and gitlinks can be staged.
"""
from __future__ import annotations

import platform
from pathlib import Path
import re
import subprocess
import sys

from libs.app.hub.release_compatibility import _git, _blob_text, ReleaseCompatibilityError

# Bootstrap changes still require a separately reviewed installation.
PROTECTED_RUNTIME_FILES = (
    "setup.sh", "venv_install_step.py", "requirements.txt", ".gitmodules",
    "pluginy.jsonc", "libs/app/menus/app_33_sftpmanagr/cifs_reconcile_service.py",
    "venv_run.py", "libs/app/scheduler_state.py", "libs/app/hub/scheduler.py",
)
_REQUIREMENTS = "requirements.txt"
_PIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*==[A-Za-z0-9][A-Za-z0-9.+!_-]*")
_OS = {"ubuntu": {"18.04", "20.04", "22.04", "24.04", "26.04"},
       "debian": {"10", "11", "12", "13"}}


class ScheduledCompatibilityError(RuntimeError):
    """Candidate cannot be safely installed unattended."""


def _requirements(root: Path, before: str, target: str) -> str:
    diff = _git(root, "diff", "--raw", "--no-renames", "-z", before, target)
    if any(b"160000" in header[1:].split(b" ", 2)[:2] for header in diff.split(b"\0")[::2] if header):
        raise ScheduledCompatibilityError("Dependency and gitlink changes must be delivered separately.")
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
        if distro.get("VERSION_ID") not in _OS.get(distro.get("ID"), set()):
            raise ScheduledCompatibilityError("OS is not in the tested unattended-update policy.")
        if sys.version_info[:2] < (3, 10) or sys.prefix == sys.base_prefix:
            raise ScheduledCompatibilityError("A working Python 3.10+ virtual environment is required.")
        changed = _git(root, "diff", "--name-only", before, target, "--", *PROTECTED_RUNTIME_FILES)
        if changed.splitlines() == [b"requirements.txt"]:
            return _requirements(root, before, target)
        if changed.strip():
            raise ScheduledCompatibilityError("Runtime setup or dependency changes require manual Update.")
        return None
    except ScheduledCompatibilityError:
        raise
    except (OSError, ValueError, UnicodeError, TypeError, ReleaseCompatibilityError, subprocess.SubprocessError) as exc:
        raise ScheduledCompatibilityError("Cannot verify unattended release compatibility.") from exc
