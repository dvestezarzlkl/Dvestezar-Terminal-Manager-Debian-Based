"""Shared probes for a selected, trusted CLI, FPM or CGI executable."""

from pathlib import Path
import re
import subprocess

from .managed_install import ManagedInstallError, _MASKED_RUNTIME_ENV


def _php(binary: Path, *args: str) -> str:
    completed = subprocess.run(
        [str(binary), *args], env=_MASKED_RUNTIME_ENV, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=15,
    )
    output = completed.stdout.decode("utf-8", errors="replace")
    if (completed.returncode or completed.stderr
            or re.search(r"(?im)^(?:PHP )?(?:warning|fatal error|notice|parse error):", output)):
        raise ManagedInstallError("apt_runtime", binary.name)
    return output


def _modules(binary: Path, args: tuple[str, ...]) -> tuple[str, ...]:
    text = _php(binary, *args, "-m")
    first, separator, zend = text.partition("[Zend Modules]")
    if not separator or not first.startswith("[PHP Modules]"):
        raise ManagedInstallError("apt_runtime", binary.name)
    names = tuple(sorted(line.strip().lower() for line in first.splitlines()[1:] if line.strip()))
    if ("core" not in names or len(set(names)) != len(names)
            or ("xdebug" in names and "xdebug" not in zend.lower().splitlines())):
        raise ManagedInstallError("apt_runtime", binary.name)
    return names
