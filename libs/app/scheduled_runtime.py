"""Prepare the exact release and its mandatory library before activation."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

from libs.JBLibs.managed_fs import ManagedFsError, ensure_managed_file, snapshot_managed_path

from libs.app.process_utils import run_bounded
from libs.app.runtime_lock import touch_runtime_operation


class ScheduledRuntimeError(RuntimeError):
    """The staged runtime could not be prepared, activated or restored."""


def _stable_interpreter(root: Path) -> Path:
    """Resolve the running executable independently of the venv launch path."""
    binary = Path("/proc/self/exe").resolve(strict=True)
    live = root / "venv310"
    meta = binary.stat()
    if (
        not stat.S_ISREG(meta.st_mode)
        or not os.access(binary, os.X_OK)
        or binary.is_relative_to(live.resolve()) or binary.is_relative_to(root / ".git")
    ):
        raise ScheduledRuntimeError("Running Python has no stable external executable.")
    return binary


def prepare_verified_staged_runtime(checkout: Path) -> bool:
    """Normalize our detached staging venv before a previous updater activates it.

    A running 2.26.14 updater launches this verifier with the candidate venv
    before swapping its live symlink. Python may have created that venv using
    an executable path through the old live venv. Fix only the owned staging
    directory. An ordinary installed verification does not take this path.
    """
    area = checkout.parent
    git_dir = area.parent
    venv = area / "venv"
    bin_dir = venv / "bin"
    if (
        checkout.name != "checkout" or git_dir.name != ".git"
        or not area.name.startswith("sysapps-runtime-") or Path(sys.prefix) != venv
        or Path(sys.executable) != bin_dir / "python"
    ):
        return False

    for directory in (git_dir.parent, git_dir, area, checkout, venv, bin_dir):
        meta = directory.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise ScheduledRuntimeError("Unsafe staged runtime directory.")

    binary = _stable_interpreter(git_dir.parent)
    config_path = venv / "pyvenv.cfg"
    config = snapshot_managed_path(config_path, max_file_bytes=4096)
    if config.kind != "file" or config.uid != 0 or config.mode & 0o022:
        raise ScheduledRuntimeError("Unsafe staged Python configuration.")
    content = config.data.decode("utf-8").splitlines()
    home_lines = [index for index, line in enumerate(content) if line.partition("=")[0].strip() == "home"]
    if len(home_lines) != 1:
        raise ScheduledRuntimeError("Staged Python configuration has no unique home.")

    launchers = (bin_dir / "python", bin_dir / "python3", bin_dir / f"python{sys.version_info.major}.{sys.version_info.minor}")
    for launcher in launchers:
        meta = launcher.lstat()
        if not stat.S_ISLNK(meta.st_mode) or meta.st_uid != 0 or launcher.resolve(strict=True) != binary:
            raise ScheduledRuntimeError("Staged Python launcher does not use the running interpreter.")

    # Older ensurepip invocations only install pip3 and pip3.N. Setup uses pip.
    pip = bin_dir / "pip"
    pip3 = bin_dir / "pip3"
    pip_executable = pip if os.path.lexists(pip) else pip3
    if pip_executable.is_symlink() and pip_executable == pip and pip.readlink() == Path("pip3"):
        pip_executable = pip3
    meta = pip_executable.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022 or not os.access(pip_executable, os.X_OK):
        raise ScheduledRuntimeError("Unsafe staged pip launcher.")

    for launcher in launchers:
        if launcher.readlink() != binary:
            launcher.unlink()
            launcher.symlink_to(binary)
    home_index = home_lines[0]
    home = f"home = {binary.parent}"
    if content[home_index] != home:
        content[home_index] = home
        try:
            ensure_managed_file(
                config_path, ("\n".join(content) + "\n").encode("utf-8"),
                mode=config.mode, uid=0, max_file_bytes=4096,
            )
        except ManagedFsError as exc:
            raise ScheduledRuntimeError("Cannot write staged Python configuration.") from exc
    if not os.path.lexists(pip):
        pip.symlink_to(pip3.name)
    return True


class ScheduledRuntime:
    """An owned venv with a stable location and a restorable launcher target."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.live = root / "venv310"
        self.area = Path(tempfile.mkdtemp(prefix="sysapps-runtime-", dir=root / ".git"))
        self.venv = self.area / "venv"
        self.python = self.venv / "bin/python"
        self.previous = self.area / "previous"
        self.replace_venv = False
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

    def _prepare_venv(self, requirements: str) -> None:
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
        if not shutil.which("7z") or not shutil.which("mount.cifs") or not self._run("node", "-v"):
            raise ScheduledRuntimeError("Existing setup prerequisites are unavailable.")
        binary = _stable_interpreter(self.root)
        self._require(str(binary), "-m", "venv", "--without-pip", str(self.venv))
        if not self._run(str(self.python), "-m", "ensurepip", "--upgrade", "--default-pip"):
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

    def prepare(self, sha: str, version: str, library_sha: str, requirements: str | None) -> None:
        """Exercise target code offline against its own checkout and exact gitlink."""
        self.replace_venv = requirements is not None
        if requirements is not None:
            self._prepare_venv(requirements)
        else:
            self.python = self.live / "bin/python"
        self._require("git", "clone", "--shared", "--no-checkout", "--no-tags", str(self.root), str(self.checkout))
        self._require("git", "checkout", "--detach", sha, cwd=self.checkout)
        library = self.checkout / "libs/JBLibs"
        self._require(
            "git", "clone", "--shared", "--no-checkout", "--no-tags", str(self.root / "libs/JBLibs"), str(library),
            cwd=self.checkout,
        )
        self._require("git", "checkout", "--detach", library_sha, cwd=library)
        self._require("bash", "-n", "setup.sh", cwd=self.checkout)
        self._require(
            str(self.python), str(self.checkout / "venv_run.py"), "--scheduler-verify", sha, version, "--offline",
            cwd=self.checkout,
        )

    def verify_dependencies(self) -> bool:
        return self._run(str(self.python), "-m", "pip", "check")

    def activate(self) -> None:
        """Switch venv under the scheduler's runtime and Hub locks."""
        if not self.replace_venv:
            return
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
        if self.replace_venv:
            shutil.rmtree(self.checkout, ignore_errors=True)
        else:
            self.discard()
