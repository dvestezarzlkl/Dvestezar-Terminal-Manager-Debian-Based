"""Shared terminal editor selection and protected file backup."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from libs.JBLibs.managed_fs import ensure_managed_directory, ensure_managed_file, snapshot_managed_path


def terminal_editor() -> str | None:
    """Find the preferred installed editor on the system executable path."""
    for name in ("mcedit", "nano", "vi"):
        executable = shutil.which(name, path=os.defpath)
        if executable:
            return executable
    return None


def edit_with_backup(path: Path, editor: str, backup_root: Path) -> tuple[Path, bool]:
    """Save an owner-only copy of an existing regular file before launching the editor."""
    original = snapshot_managed_path(path)
    if original.kind != "file":
        raise ValueError("The target file is no longer available")
    ensure_managed_directory(backup_root, mode=0o700, uid=os.geteuid())
    folder = Path(tempfile.mkdtemp(prefix="edit-", dir=backup_root))
    backup = folder / path.name
    ensure_managed_file(backup, original.data, mode=0o600)
    try:
        result = subprocess.run([editor, str(path)], check=False)
    except OSError:
        return backup, False
    return backup, result.returncode == 0
