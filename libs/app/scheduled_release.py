"""Read the candidate unattended-update contract without executing target code.

The first scheduler release is check-only until a real canary is accepted.
A later immutable release must explicitly opt in; dependency/bootstrap
changes require manual review, even when the target opts in.
"""
from __future__ import annotations

import json
import platform
from pathlib import Path
import re
import subprocess
import sys

from libs.app.hub.release_compatibility import _git, _blob_text, ReleaseCompatibilityError

POLICY_NAME = "scheduled_release_policy.json"
# Setup/bootstrap changes are deliberately manual until a dedicated compatibility
# contract can prove them safe. Ordinary Python/module/gitlink updates qualify.
PROTECTED_RUNTIME_FILES = (
    "setup.sh", "venv_install_step.py", "requirements.txt", ".gitmodules",
    "pluginy.jsonc", "libs/app/menus/app_33_sftpmanagr/cifs_reconcile_service.py",
    "venv_run.py", "libs/app/scheduler_state.py", "libs/app/hub/scheduler.py",
)
_OS = {"ubuntu": {"18.04", "20.04", "22.04", "24.04"},
       "debian": {"10", "11", "12", "13"}}


class ScheduledCompatibilityError(RuntimeError):
    """Candidate cannot be safely installed unattended."""


def verify_scheduled_target(root: Path, *, before: str, target: str) -> None:
    if not all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (before, target)):
        raise ScheduledCompatibilityError("Invalid release SHA.")
    try:
        distro = platform.freedesktop_os_release()
        if distro.get("VERSION_ID") not in _OS.get(distro.get("ID"), set()):
            raise ScheduledCompatibilityError("OS is not in the tested unattended-update policy.")
        if sys.version_info[:2] < (3, 10) or sys.prefix == sys.base_prefix:
            raise ScheduledCompatibilityError("A working Python 3.10+ virtual environment is required.")
        listing = _git(root, "ls-tree", "--full-tree", target, "--", POLICY_NAME).decode("ascii").strip()
        meta, name = listing.split("\t")
        mode, kind, blob = meta.split()
        if mode != "100644" or kind != "blob" or name != POLICY_NAME or not re.fullmatch(r"[0-9a-f]{40}", blob):
            raise ScheduledCompatibilityError("Invalid candidate unattended-update policy.")
        payload, _ = _blob_text(root, blob, 4096)
        policy = json.loads(payload)
        if (
            not isinstance(policy, dict) or set(policy) != {"format", "allow_unattended"}
            or type(policy["format"]) is not int or policy["format"] != 1
            or policy["allow_unattended"] is not True
        ):
            raise ScheduledCompatibilityError("Candidate is not approved for unattended installation.")
        changed = _git(root, "diff", "--name-only", before, target, "--", *PROTECTED_RUNTIME_FILES)
        if changed.strip():
            raise ScheduledCompatibilityError("Runtime setup or dependency changes require manual Update.")
    except ScheduledCompatibilityError:
        raise
    except (OSError, ValueError, UnicodeError, TypeError, ReleaseCompatibilityError, subprocess.SubprocessError) as exc:
        raise ScheduledCompatibilityError("Cannot verify unattended release compatibility.") from exc
