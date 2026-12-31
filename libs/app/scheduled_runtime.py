"""Prepare the exact release and its mandatory library before activation."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

from libs.app.process_utils import run_bounded
from libs.app.hub.release_compatibility import ReleaseCompatibilityError
from libs.app.runtime_lock import touch_runtime_operation
from libs.app.scheduled_release import ScheduledCompatibilityError, _requirements


class ScheduledRuntimeError(RuntimeError):
    """The staged runtime could not be prepared, activated or restored."""


def _trusted_dir(directory: Path) -> None:
    meta = directory.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
        raise ScheduledRuntimeError(f"Unsafe Python environment directory: {directory}")


def _pip_wheel(directory: Path) -> Path | None:
    """Only one root-owned, non-writable distribution wheel is a valid seed."""
    if not directory.exists():
        return None
    _trusted_dir(directory)
    wheels = list(directory.glob("pip-*-py3-none-any.whl"))
    if not wheels:
        return None
    if len(wheels) != 1:
        raise ScheduledRuntimeError("Ambiguous pip wheel selection.")
    meta = wheels[0].lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
        raise ScheduledRuntimeError("Unsafe pip wheel.")
    return wheels[0]


def installed_environment(root: Path, *, entry: Path | None = None) -> Path | None:
    """Recognize the physical directory or one absolute link left by 2.26.14+."""
    live = entry if entry is not None else root / "venv310"
    if not os.path.lexists(live):
        return None
    target = live
    if live.is_symlink():
        target = live.readlink()
        if (live.lstat().st_uid != 0 or target.name != "venv" or
                target.parent.parent != root / ".git" or
                not target.parent.name.startswith("sysapps-runtime-")):
            raise ScheduledRuntimeError("Unsupported venv310 link. Nothing was changed.")
        _trusted_dir(root / ".git")
        _trusted_dir(target.parent)
    _trusted_dir(target)
    config = (target / "pyvenv.cfg").lstat()
    if not stat.S_ISREG(config.st_mode) or config.st_uid or config.st_mode & 0o022:
        raise ScheduledRuntimeError("The installed directory is not a trusted venv.")
    return target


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


class ScheduledRuntime:
    """Prepare outside Git, build at the final path and undo only our own work."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.live = root / "venv310"
        _trusted_dir(root)
        self.original = installed_environment(root)
        self._entry = self.live.lstat() if self.original is not None else None
        self.area = Path(tempfile.mkdtemp(prefix=".sysapps-runtime-", dir=root))
        self.venv = self.area / "venv"
        self.python = self.venv / "bin/python"
        self.previous = self.area / "previous"
        self.wheels = self.area / "wheels"
        self.manifest = self.area / "requirements.txt"
        self.binary: Path | None = None
        self._legacy_payload: Path | None = None
        self._active: os.stat_result | None = None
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
        for name in ("PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV", "PIP_TARGET", "PIP_PREFIX", "PIP_USER"):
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

    def _seed(self, directory: Path) -> None:
        if self.binary is None:
            raise ScheduledRuntimeError("No verified base interpreter.")
        self._require(str(self.binary), "-I", "-m", "venv", "--without-pip", str(directory))
        python = str(directory / "bin/python")
        if self._run(python, "-I", "-m", "ensurepip", "--default-pip"):
            return
        wheel = _pip_wheel(self.wheels) or _pip_wheel(Path("/usr/share/python-wheels"))
        if wheel is None and directory == self.venv and sys.prefix != sys.base_prefix:
            # Same fallback as the previous scheduler, but never download during activation.
            from importlib.metadata import version as installed_version
            self._require(
                str(self.live / "bin/python"), "-I", "-m", "pip", "download", "--no-deps",
                "--dest", str(self.wheels), f"pip=={installed_version('pip')}", timeout=300,
            )
            wheel = _pip_wheel(self.wheels)
        if wheel is None:
            raise ScheduledRuntimeError("Chybí ensurepip i distribuční balík python3-pip-whl.")
        self._require(
            python, "-I", "-c",
            "import runpy,sys;sys.path.insert(0,sys.argv.pop(1));runpy.run_module('pip',run_name='__main__')",
            str(wheel), "install", "--no-index", "--no-deps", "--ignore-installed", str(wheel),
        )

    def _install_pins(self) -> None:
        self._require(str(self.python), "-I", "-m", "pip", "install", "--no-index", "--no-deps",
                      "--find-links", str(self.wheels), "-r", str(self.manifest), timeout=300)
        if not self.verify_dependencies():
            raise ScheduledRuntimeError("Candidate dependency validation failed.")

    def usable_python(self) -> Path | None:
        """Return the external base of a healthy installed environment, if any."""
        python = self.live / "bin/python"
        if (self.original is None or not (self.live / "bin/activate").is_file()
                or not self._run(str(python), "-I", "-c",
                                 "import ssl,sqlite3,sys,venv;sys.exit(sys.prefix==sys.base_prefix or sys.version_info[:2] < (3,10))")
                or not self._run(str(python), "-I", "-m", "pip", "check")):
            return None
        external = python.resolve(strict=True)
        return external if not external.is_relative_to(self.root) else None

    def prepare_venv(self, requirements: str, binary: Path) -> None:
        """Use exactly the same wheels for the test and final environments."""
        self.replace_venv = True
        self.binary = binary.resolve(strict=True)
        if self.binary.is_relative_to(self.root):
            raise ScheduledRuntimeError("An external Python interpreter is required.")
        self._require(str(self.binary), "-I", "-c",
                      "import ssl,sqlite3,sys,venv;sys.exit(sys.version_info[:2] < (3,10))")
        self.wheels.mkdir(mode=0o700)
        self.manifest.write_text(requirements, encoding="utf-8")
        self._seed(self.venv)
        self._require(str(self.python), "-I", "-m", "pip", "download", "--only-binary=:all:",
                      "--no-deps", "--dest", str(self.wheels), "-r", str(self.manifest), timeout=600)
        # A local or remote --find-links value would otherwise be consulted
        # even with --no-index. Only use the material we just prepared.
        self.env.pop("PIP_FIND_LINKS", None)
        self.env.update(PIP_CONFIG_FILE=os.devnull, PIP_NO_INDEX="1")
        self._install_pins()

    def check_installed_pins(self, python: Path, requirements: str) -> None:
        self._require(str(python), "-I", "-c",
                      "import sys,importlib.metadata as m;"
                      "sys.exit(any(m.version(n)!=v for n,v in (s.split('==') for s in sys.argv[1:])))",
                      *requirements.splitlines())

    def prepare_legacy_payload(self, requirements: str, binary: Path, *, installed: bool = False) -> None:
        """A running 2.26.21 scheduler passes installed packages, not wheels."""
        source = self.original
        if source is None or source == self.live or self.usable_python() != binary:
            raise ScheduledRuntimeError("Unverified legacy environment.")
        if not installed:
            manifest = source.parent / "requirements.txt"
            meta = manifest.lstat()
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid or meta.st_mode & 0o022
                    or meta.st_size > 65536 or manifest.read_text(encoding="utf-8") != requirements):
                raise ScheduledRuntimeError("Prepared dependencies do not match the release.")
        self.env.pop("PIP_FIND_LINKS", None)
        self.env.update(PIP_CONFIG_FILE=os.devnull, PIP_NO_INDEX="1")
        self.manifest.write_text(requirements, encoding="utf-8")
        self.check_installed_pins(source / "bin/python", requirements)
        self._legacy_payload = source
        self.binary = binary
        self.replace_venv = True

    def _install_legacy_payload(self, source: Path) -> None:
        """Build a fresh venv at its final path. Keep the old updater's files intact."""
        self._require(str(self.binary), "-I", "-m", "venv", "--without-pip", str(self.live))
        (site,) = (self.live / "lib").glob("python*/site-packages")
        packages = source / site.relative_to(self.live)
        for directory in (source / "bin", source / "lib", packages.parent, packages):
            _trusted_dir(directory)
        if any(path.is_symlink() for path in packages.rglob("*")):
            raise ScheduledRuntimeError("Unsupported link in staged packages.")
        shutil.copytree(packages, site, dirs_exist_ok=True, symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        # Keep venv's new Python links and activation scripts. Only console
        # entry points generated for the prepared interpreter are transferable.
        for launcher in (source / "bin").iterdir():
            dest = self.live / "bin" / launcher.name
            if os.path.lexists(dest):
                continue
            if launcher.name == "pip" and launcher.is_symlink() and launcher.readlink() == Path("pip3"):
                launcher = launcher.with_name("pip3")
            info = launcher.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o022
                    or info.st_size > 1048576):
                raise ScheduledRuntimeError("Unsafe prepared launcher.")
            first, _, body = launcher.read_bytes().partition(b"\n")
            if first not in (b"#!" + os.fsencode(path / "bin/python") for path in (source, self.live)):
                raise ScheduledRuntimeError("Unexpected prepared launcher interpreter.")
            dest.write_bytes(b"#!" + os.fsencode(self.python) + b"\n" + body)
            dest.chmod(info.st_mode & 0o755)
        self._require(str(self.live / "bin/pip"), "--version")
        if not self.verify_dependencies():
            raise ScheduledRuntimeError("Converted dependencies failed pip check.")

    def prepare(self, sha: str, version: str, library_sha: str, requirements: str | None) -> None:
        """Exercise target code offline against its own checkout and exact gitlink."""
        usable = self.usable_python()
        if requirements is None and (usable is None or self.live.is_symlink()):
            try:
                requirements = _requirements(self.root, sha)
            except (ValueError, ScheduledCompatibilityError, ReleaseCompatibilityError) as exc:
                raise ScheduledRuntimeError("Invalid replacement requirements.") from exc
        if requirements is not None:
            if not shutil.which("7z") or not shutil.which("mount.cifs") or not self._run("node", "-v"):
                raise ScheduledRuntimeError("Existing setup prerequisites are unavailable.")
            binary = usable or _stable_interpreter(self.root)
            if not usable and self._run("/usr/bin/python3", "-I", "-c",
                                        "import ssl,sqlite3,sys,venv;sys.exit(sys.version_info[:2] < (3,10))"):
                binary = Path("/usr/bin/python3")
            print(f"Připravuji fyzický venv310 s {binary.resolve()} a ověřuji závislosti.", flush=True)
            self.prepare_venv(requirements, binary)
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
        return self._run(str(self.python), "-I", "-m", "pip", "check")

    def activate(self) -> None:
        """Recreate at the canonical path so scripts and activation point there."""
        if not self.replace_venv:
            return
        if (installed_environment(self.root) != self.original or
                (self._entry is not None and not os.path.samestat(self._entry, self.live.lstat()))):
            raise ScheduledRuntimeError("The installed environment changed during preparation.")
        if self.original is not None:
            self.live.rename(self.previous)
        self.live.mkdir(mode=0o755)
        self._active = self.live.lstat()
        self.python = self.live / "bin/python"
        if self._legacy_payload is not None:
            self._install_legacy_payload(self._legacy_payload)
            return
        self._seed(self.live)
        self._install_pins()

    def restore(self) -> None:
        """Restore the known venv or fail without overwriting an unknown path."""
        if self._active is not None:
            if not os.path.samestat(self._active, self.live.lstat()):
                raise ScheduledRuntimeError("The live virtual environment changed during update.")
            self.live.rename(self.area / "failed")
            self._active = None
        if os.path.lexists(self.previous):
            if os.path.lexists(self.live):
                raise ScheduledRuntimeError("Refusing to overwrite an unexpected runtime.")
            self.previous.rename(self.live)

    def discard(self) -> None:
        """Clean an unactivated or verified rolled-back staging directory."""
        shutil.rmtree(self.area)

    def retain_runtime(self) -> None:
        """Only the physical venv310 survives success. Never follow a legacy link."""
        self.discard()
