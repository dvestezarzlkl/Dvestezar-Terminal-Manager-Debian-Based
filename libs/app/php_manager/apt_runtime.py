"""Reproduce the installed 8.2 CLI/FPM extension sets in a private verified build."""

from dataclasses import dataclass, replace
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

from libs.JBLibs.managed_fs import snapshot_managed_path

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
# actions/runs/52115275498 at fca74fc211e2cd08746990fb78a9bd5c75ffea3b
_ARTIFACTS = {
    artifact.ubuntu: artifact for artifact in (
        ManagedArtifact("20.04", 17978438983, 48442496,
                        "7169d1de4d2ac37a66c56f0264a7a5e7ace1887466eb14108f4eaf094b3f5178",
                        47779569, "475cea229a945d0cab41bc9ac3fc3df38268082a4709ba1662ad3edfbef30bc2",
                        "8443806393e68bc5cfeba4f4051220bc37d661afa387907abaea884971ae5b77"),
        ManagedArtifact("24.04", 17977923530, 40665127,
                        "e7790d77a25d27d16f08b63f979859bda331b0bda10a80ab94bbd946384ee5f8",
                        40361502, "2e2b7d5cc9a1b89f8d251081480bf730c02d79428ab36e08e4e78ab34c8a6d13",
                        "e0a6cbe18b55853f66e859faf2b9c2181f1eb65dfb8e93ade68c4340da146a55"),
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

    @classmethod
    def from_record(cls, data: dict[str, object]) -> "Runtime":
        """Read a saved per-SAPI runtime description from a build manifest."""
        def sequence(key: str) -> tuple[str, ...]:
            values = data[key]
            if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
                raise ManagedInstallError("receipt_check")
            return tuple(values)

        version = data["version"]
        if not isinstance(version, str) or not re.fullmatch(r"8\.2\.\d+", version):
            raise ManagedInstallError("receipt_check")
        cli, fpm = sequence("executables")
        return cls(version, sequence("cli"), sequence("fpm"), (cli, fpm))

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


def inspect_runtime(
    root: Path | None, *, live: bool = False, ini_root: Path | None = None,
) -> Runtime:
    """Check both SAPIs separately. Never log the phpinfo output or the contents of an ini."""
    cli, fpm = (root / "bin/php", root / "sbin/php-fpm") if root else (APT_CLI, APT_FPM)
    versions: list[str] = []
    loaded: list[tuple[str, ...]] = []
    for sapi, binary in (("cli", cli), ("fpm", fpm)):
        args: tuple[str, ...] = ()
        if root and (not live or sapi == "fpm"):
            args = ("-c", str((ini_root or root) / sapi / "php.ini"))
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


def inspect_apcu_version(root: Path, ini: Path | None = None) -> str:
    """Read APCu from this verified runtime, independent of future build pins.

    The caller has already checked the immutable tree and CLI/FPM identity.
    Comparing this value with the website also checks both SAPIs agree.
    """
    version = _php(root / "bin/php", "-c", str(ini or root / "cli/php.ini"),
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


def _ini_header(directory: Path) -> bytes:
    return f'extension_dir="{directory / MODULES}"\n'.encode()


def validate_candidate(
    root: Path, pool_config: Path, *, apcu_version: str | None = None,
) -> Runtime:
    """Load both SAPIs against this tree and start a temporary FPM listener."""
    from .fpm_service import validate_fpm_config

    with tempfile.TemporaryDirectory(prefix="apt82-", dir="/run") as tmp:
        scratch = Path(tmp)
        stable = _ini_header(CURRENT)
        for sapi in ("cli", "fpm"):
            saved = snapshot_managed_path(root / sapi / "php.ini")
            if not saved.data.startswith(stable):
                raise ManagedInstallError("apt_config")
            folder = scratch / sapi
            folder.mkdir(mode=0o700)
            (folder / "php.ini").write_bytes(_ini_header(root) + saved.data[len(stable):])
        target = inspect_runtime(root, ini_root=scratch)
        apcu = inspect_apcu_version(root, scratch / "cli/php.ini")
        if "apcu" not in target.fpm or (apcu_version is not None and apcu != apcu_version):
            raise ManagedInstallError("apt_modules", "APCu")
        binary, ini = root / "sbin/php-fpm", scratch / "fpm/php.ini"
        if not validate_fpm_config(binary, pool_config, ini):
            raise ManagedInstallError("fpm_check")
        smoke_pool(binary, ini, scratch)
        return target


def _validate_artifact_runtime(
    root: Path, source: Runtime, plan: ManagedInstallPlan, pool_config: Path,
) -> Runtime:
    target = validate_candidate(root, pool_config, apcu_version=plan.profile.apcu_version)
    target.require(source)
    if target.version != plan.build.version or target.executables[0] != plan.artifact.cli_sha256:
        raise ManagedInstallError("artifact_digest")
    return target


def configure_candidate(root: Path, source: Runtime, plan: ManagedInstallPlan) -> Runtime:
    """Import the local APT profile for the first migration."""
    for sapi, executable in (("cli", "bin/php"), ("fpm", "sbin/php-fpm")):
        inputs = _ini_sources(sapi)
        text = "\n".join(path.read_text(encoding="utf-8") for path in inputs)
        body = _compose_ini(text, getattr(source, sapi), _modules(root / executable, ("-n",)), root / MODULES)
        folder = root / sapi
        folder.mkdir(mode=0o755)
        folder.chmod(0o755)
        ini = folder / "php.ini"
        ini.write_bytes(_ini_header(CURRENT) + body.encode())
        ini.chmod(0o644 if sapi == "cli" and all(p.stat().st_mode & 4 for p in inputs) else 0o600)
    return _validate_artifact_runtime(root, source, plan, POOL_CONFIG)


def configure_update_candidate(
    root: Path, origin: Path, source: Runtime, plan: ManagedInstallPlan, pool_config: Path,
) -> Runtime:
    """Carry the checked local settings and native PECL modules without reading APT files."""
    for name in sorted(_PECL.intersection((*source.cli, *source.fpm))):
        saved = origin / MODULES / (name + ".so")
        destination = root / MODULES / saved.name
        if not _protected(saved, stat.S_IFREG) or destination.exists():
            raise ManagedInstallError("apt_modules", name)
        shutil.copyfile(saved, destination)
        destination.chmod(0o644)
    for sapi in ("cli", "fpm"):
        saved_ini = snapshot_managed_path(origin / sapi / "php.ini")
        if saved_ini.kind != "file" or saved_ini.uid != 0 or saved_ini.mode not in (0o600, 0o644):
            raise ManagedInstallError("apt_config")
        folder = root / sapi
        folder.mkdir(mode=0o755)
        folder.chmod(0o755)
        ini = folder / "php.ini"
        ini.write_bytes(saved_ini.data)
        ini.chmod(saved_ini.mode)
    target = _validate_artifact_runtime(root, source, plan, pool_config)
    if (target.cli, target.fpm) != (source.cli, source.fpm):
        raise ManagedInstallError("apt_modules")
    return target
