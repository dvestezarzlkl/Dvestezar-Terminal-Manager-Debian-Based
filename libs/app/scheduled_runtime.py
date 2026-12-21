"""Prepare a pinned dependency change before touching the installed runtime."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

from libs.app.process_utils import run_bounded
from libs.app.runtime_lock import touch_runtime_operation


class ScheduledRuntimeError(RuntimeError):
    """The staged runtime could not be prepared, activated or restored."""


class ScheduledRuntime:
    """An owned venv with a stable location and a restorable launcher target."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.live = root / "venv310"
        self.area = Path(tempfile.mkdtemp(prefix="sysapps-runtime-", dir=root / ".git"))
        self.venv = self.area / "venv"
        self.python = self.venv / "bin/python"
        self.previous = self.area / "previous"
        self.checkout = self.area / "checkout"
        self.env = {
            **os.environ,
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "PIP_NO_INPUT": "1",
            "PIP_ONLY_BINARY": ":all:",
            "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        }
        for name in ("PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV"):
            self.env.pop(name, None)

    def _run(self, *args: str, cwd: Path | None = None, timeout: int = 120) -> bool:
        try:
            code = run_bounded(
                list(args), cwd=cwd or self.root, env=self.env,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        touch_runtime_operation()
        return code == 0

    def _require(self, *args: str, cwd: Path | None = None, timeout: int = 120) -> None:
        if not self._run(*args, cwd=cwd, timeout=timeout):
            raise ScheduledRuntimeError("Candidate runtime preparation failed.")

    def prepare(self, sha: str, version: str, requirements: str) -> None:
        current = self.live.resolve(strict=True)
        if current != self.live:
            # Only reuse a staged venv already published by this updater.
            if (
                current.name != "venv"
                or current.parent.parent != self.root / ".git"
                or not current.parent.name.startswith("sysapps-runtime-")
            ):
                raise ScheduledRuntimeError("Unsupported installed Python environment path.")
        meta = current.stat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise ScheduledRuntimeError("Unsafe installed Python environment ownership.")
        # The regular setup must have no reason to provision OS packages. Its
        # managed unit/bootstrap source and all gitlinks were checked unchanged.
        if not shutil.which("7z") or not shutil.which("mount.cifs") or not self._run("node", "-v"):
            raise ScheduledRuntimeError("Existing setup prerequisites are unavailable.")
        self._require(str(self.live / "bin/python"), "-m", "venv", "--without-pip", str(self.venv))
        if not self._run(str(self.python), "-m", "ensurepip", "--upgrade"):
            # Some distribution interpreters omit ensurepip. Reuse the exact
            # installed pip version to seed the new interpreter without
            # copying the original site-packages or installing into it.
            from importlib.metadata import version as installed_version

            self._require(
                str(self.live / "bin/python"), "-m", "pip", "--python", str(self.python),
                "install", f"pip=={installed_version('pip')}", timeout=300,
            )
        manifest = self.area / "requirements.txt"
        manifest.write_text(requirements, encoding="utf-8")
        self._require(str(self.python), "-m", "pip", "install", "-r", str(manifest), timeout=600)
        if not self.verify_dependencies():
            raise ScheduledRuntimeError("Candidate dependency validation failed.")

        self._require("git", "clone", "--shared", "--no-checkout", "--no-tags", str(self.root), str(self.checkout))
        self._require("git", "checkout", "--detach", sha, cwd=self.checkout)
        library = self.checkout / "libs/JBLibs"
        self._require(
            "git", "clone", "--shared", "--no-tags", str(self.root / "libs/JBLibs"), str(library),
            cwd=self.checkout,
        )
        self._require(
            str(self.python), str(self.checkout / "venv_run.py"), "--scheduler-verify", sha, version,
            cwd=self.checkout,
        )

    def verify_dependencies(self) -> bool:
        return self._run(str(self.python), "-m", "pip", "check")

    def activate(self) -> None:
        """Switch venv under the scheduler's runtime and Hub locks."""
        link = self.area / "activation"
        link.symlink_to(self.venv, target_is_directory=True)
        self.live.rename(self.previous)
        link.replace(self.live)

    def restore(self) -> None:
        """Restore the known venv or fail without overwriting an unknown path."""
        if not os.path.lexists(self.previous):
            return
        if os.path.lexists(self.live):
            if not self.live.is_symlink() or self.live.resolve() != self.venv:
                raise ScheduledRuntimeError("The live virtual environment changed during update.")
            self.live.unlink()
        self.previous.rename(self.live)

    def discard(self) -> None:
        """Clean an unactivated or verified rolled-back staging directory."""
        shutil.rmtree(self.area, ignore_errors=True)

    def retain_runtime(self) -> None:
        """The launcher uses the staged venv in place after successful setup."""
        shutil.rmtree(self.checkout, ignore_errors=True)
