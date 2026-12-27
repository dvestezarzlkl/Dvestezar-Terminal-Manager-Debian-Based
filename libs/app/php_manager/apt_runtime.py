"""Reproduce the installed 8.2 CLI/FPM extension sets in a private verified build."""

from dataclasses import dataclass, replace
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

from .discovery import _installed_dpkg_package
from .managed_health import smoke_pool
from .managed_install import (
    ManagedArtifact, ManagedInstallError, ManagedInstallPlan, _MASKED_RUNTIME_ENV,
    _OPCACHE, target_php82,
)
from .managed_inventory import _digest, _protected

ROOT = Path("/opt/phpsys/apt82")
CURRENT = ROOT / "current"
APT_CLI = Path("/usr/bin/php8.2")
APT_FPM = Path("/usr/sbin/php-fpm8.2")
CONFIG = Path("/etc/php/8.2")
POOL_CONFIG = CONFIG / "fpm/php-fpm.conf"
MODULES = _OPCACHE.parent
# actions/runs/51675082499 at 88012c2ffac2342783878490f229a53105b68b14
_ARTIFACTS = {
    artifact.ubuntu: artifact for artifact in (
        ManagedArtifact("20.04", 17804253310, 48448148,
                        "e8138af1dbe4e8d4ff3f35cd6c25e8f8535aeeaaf2397b7b1701fd86228289a4",
                        47780653, "8eed89c91265bb94403e3f5c1c08402f174b3e9b234b23201386919e64a8f18d",
                        "63522d54d4c296264e406b7caeee14ef6744652e5798ae154770d64424b6a3e5"),
        ManagedArtifact("24.04", 17803159702, 40667910,
                        "e445c94dca0099b740fb8c0b5b0b2b74bdb117066fa771562013d8a6376d2549",
                        40365570, "796a2a67e4512f05ba19e0ef75445891b3e18b2915650d3f4b2cfdbb43643a68",
                        "ef1656b3547f5a81158c738f58db42d2ef99b6319343351c56a7d58e1352d7cf"),
    )
}
_PECL = frozenset({"igbinary", "msgpack", "memcached", "redis", "xdebug", "imagick"})
_EXTENSION = re.compile(r"(?i)^\s*(zend_extension|extension)\s*=\s*(.*?)\s*(?:;.*)?$")


def transition_plan() -> ManagedInstallPlan:
    base = target_php82()
    artifact = _ARTIFACTS.get(base.artifact.ubuntu)
    if artifact is None:
        raise ManagedInstallError("platform")
    return replace(base, artifact=artifact)


@dataclass(frozen=True)
class Runtime:
    version: str
    cli: tuple[str, ...]
    fpm: tuple[str, ...]
    executables: tuple[str, str]

    def require(self, source: "Runtime") -> None:
        missing = [f"{sapi}: {name}" for sapi in ("cli", "fpm")
                   for name in sorted(set(getattr(source, sapi)) - set(getattr(self, sapi)))]
        if missing:
            raise ManagedInstallError("apt_modules", ", ".join(missing))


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
    first, separator, _ = text.partition("[Zend Modules]")
    if not separator or not first.startswith("[PHP Modules]"):
        raise ManagedInstallError("apt_runtime", binary.name)
    names = tuple(sorted(line.strip().lower() for line in first.splitlines()[1:] if line.strip()))
    if "core" not in names or len(set(names)) != len(names):
        raise ManagedInstallError("apt_runtime", binary.name)
    return names


def inspect_runtime(root: Path | None, *, live: bool = False) -> Runtime:
    """Check both SAPIs separately. Never log the phpinfo output or the contents of an ini."""
    cli, fpm = (root / "bin/php", root / "sbin/php-fpm") if root else (APT_CLI, APT_FPM)
    versions: list[str] = []
    loaded: list[tuple[str, ...]] = []
    for sapi, binary in (("cli", cli), ("fpm", fpm)):
        args: tuple[str, ...] = ()
        if root and (not live or sapi == "fpm"):
            args = ("-c", str(root / sapi / "php.ini"))
        info = _php(binary, *args, "-i")
        version = re.search(r"(?m)^PHP Version => (8\.2\.\d+)$", info)
        if not version or not {"PHP Extension Build => API20220829,NTS",
                               "Zend Extension Build => API420220829,NTS"} <= set(info.splitlines()):
            raise ManagedInstallError("runtime_abi")
        versions.append(version[1])
        loaded.append(_modules(binary, args))
    if versions[0] != versions[1]:
        raise ManagedInstallError("apt_runtime")
    return Runtime(versions[0], loaded[0], loaded[1], (_digest(cli), _digest(fpm)))


def inspect_apcu_version(root: Path) -> str:
    """Read APCu from this verified runtime, independent of future build pins.

    The caller has already checked the immutable tree and CLI/FPM identity.
    Comparing this value with the website also checks both SAPIs agree.
    """
    version = _php(root / "bin/php", "-c", str(root / "cli/php.ini"),
                   "-r", 'echo phpversion("apcu") ?: "";')
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z][A-Za-z0-9.-]*)?", version):
        raise ManagedInstallError("apt_runtime", "apcu")
    return version


def _pecl(module: str, target: Path) -> None:
    """Only carry a local versioned dpkg module with its original checksums, never an arbitrary .so."""
    path = Path("/usr/lib/php/20220829") / (module + ".so")
    package = _installed_dpkg_package(path)
    if (module not in _PECL or not path.is_file() or not _protected(path, stat.S_IFREG)
            or not package or package.package != "php8.2-" + module):
        raise ManagedInstallError("apt_modules", module)
    verified = subprocess.run(
        ["/usr/bin/dpkg", "--verify", package.package], env=_MASKED_RUNTIME_ENV,
        stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=False,
    )
    if verified.returncode or verified.stderr or any(
            row.endswith(str(path).encode()) for row in verified.stdout.splitlines()):
        raise ManagedInstallError("apt_modules", module)
    if not target.exists():
        shutil.copyfile(path, target)
        target.chmod(0o644)
    if _digest(path) != _digest(target):
        raise ManagedInstallError("apt_modules", module)


def _ini_sources(sapi: str) -> tuple[Path, ...]:
    folder = CONFIG / sapi
    result = (folder / "php.ini", *sorted((folder / "conf.d").glob("*.ini")))
    for path in result:
        original = path.resolve(strict=True)
        if (not original.is_relative_to(CONFIG) or not _protected(original, stat.S_IFREG)
                or original.stat().st_size > 1024 * 1024):
            raise ManagedInstallError("apt_config")
    return result


def _compose_ini(raw: str, wanted: tuple[str, ...], builtin: tuple[str, ...],
                 modules: Path) -> str:
    """Keep local settings and extension order, replacing only loader directives."""
    lines: list[str] = []
    seen: set[str] = set()
    for line in raw.splitlines():
        if re.match(r"(?i)^\s*extension_dir\s*=", line):
            continue
        match = _EXTENSION.fullmatch(line)
        if not match:
            lines.append(line)
            continue
        value = match[2].strip("\"'")
        module = re.fullmatch(r"(?:/usr/lib/php/20220829/)?([a-zA-Z0-9_]+)(?:\.so)?", value)
        if not module:
            raise ManagedInstallError("apt_config")
        name = module[1].lower()
        key = "zend opcache" if name == "opcache" else name
        if key in seen or key not in wanted:
            raise ManagedInstallError("apt_modules", name)
        seen.add(key)
        if key in builtin:
            continue
        target = modules / (name + ".so")
        if name in _PECL:
            _pecl(name, target)
        elif not target.is_file():
            raise ManagedInstallError("apt_modules", name)
        lines.append(f"{match[1]}={target.name}")
    # Ubuntu builds sodium and CLI pcntl statically. They have no conf.d file.
    for name in ("sodium", "pcntl"):
        if name in wanted and name not in builtin and name not in seen:
            lines.insert(0, f"extension={name}.so")
    return "\n".join(lines) + "\n"


def configure_candidate(root: Path, source: Runtime, plan: ManagedInstallPlan) -> Runtime:
    """Validate the exact local profile before creating a drop-in or restarting a service."""
    for sapi, executable in (("cli", "bin/php"), ("fpm", "sbin/php-fpm")):
        inputs = _ini_sources(sapi)
        text = "\n".join(path.read_text(encoding="utf-8") for path in inputs)
        body = _compose_ini(text, getattr(source, sapi), _modules(root / executable, ("-n",)), root / MODULES)
        folder = root / sapi
        folder.mkdir(mode=0o755)
        folder.chmod(0o755)
        ini = folder / "php.ini"
        ini.write_text(f'extension_dir="{root / MODULES}"\n' + body, encoding="utf-8")
        ini.chmod(0o644 if sapi == "cli" and all(p.stat().st_mode & 4 for p in inputs) else 0o600)
    target = inspect_runtime(root)
    target.require(source)
    if (target.version != plan.build.version or target.executables[0] != plan.artifact.cli_sha256
            or "apcu" not in target.fpm or "apcu" not in target.cli):
        raise ManagedInstallError("artifact_digest")
    fpm, ini = root / "sbin/php-fpm", root / "fpm/php.ini"
    from .fpm_service import validate_fpm_config
    if not validate_fpm_config(fpm, POOL_CONFIG, ini):
        raise ManagedInstallError("fpm_check")
    with tempfile.TemporaryDirectory(prefix="apt82-", dir="/run") as tmp:
        smoke_pool(fpm, ini, Path(tmp))
    for sapi in ("cli", "fpm"):
        path = root / sapi / "php.ini"
        path.write_bytes(path.read_bytes().replace(str(root / MODULES).encode(),
                                                    str(CURRENT / MODULES).encode(), 1))
    return target
