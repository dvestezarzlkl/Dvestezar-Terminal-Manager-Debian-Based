"""Conservative, read-only PHP runtime discovery.

The discovery phase deliberately separates three questions which are easy to
confuse on a server:

* which PHP-like files exist and where they came from,
* which of those files have an explicit, trusted origin and may be inspected,
* which FPM services/pools and ISPConfig markers are visible without taking
  ownership of their configuration.

An arbitrary file found through ``PATH`` or a search directory is metadata
only.  It is never executed until its canonical path is inside an explicitly
trusted system root with proven installed-package origin.  A ``/opt/phpsys``
build manifest is metadata-only in this phase; it does not by itself prove
integrity, ownership or repository origin and therefore never authorizes
execution.
No package candidate lookup, database access, service control or write is
performed here.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from html import unescape
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence


PHP_CLI_NAME = re.compile(r"^php(?:[0-9]+(?:\.[0-9]+)?)?$", re.IGNORECASE)
PHP_CGI_NAME = re.compile(
    r"^(?:php(?:[0-9]+(?:\.[0-9]+)?)?-cgi|php-cgi(?:[0-9]+(?:\.[0-9]+)?)?)$",
    re.IGNORECASE,
)
PHP_FPM_NAME = re.compile(
    r"^(?:php(?:[0-9]+(?:\.[0-9]+)?)?-fpm|php-fpm(?:[0-9]+(?:\.[0-9]+)?)?)$",
    re.IGNORECASE,
)
PHP_VERSION = re.compile(r"PHP\s+(\d+\.\d+\.\d+)", re.IGNORECASE)
PHP_VERSION_FROM_NAME = re.compile(
    r"php(?:([0-9]+(?:\.[0-9]+)?)|-(?:fpm|cgi)([0-9]+(?:\.[0-9]+)?))",
    re.IGNORECASE,
)
PACKAGE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:-]{0,255}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)
DEBIAN_RELEASE_VERSION = re.compile(r"(?:^|[+~.-])deb\d+(?:[a-z]|$)", re.IGNORECASE)
DISTRIBUTION_MARKERS = ("ubuntu", "debian", "raspbian")

DEFAULT_DIRS = ("/usr/bin", "/usr/sbin", "/usr/local/bin", "/opt/phpsys/current")
DEFAULT_TRUSTED_SYSTEM_ROOTS = ("/usr/bin", "/usr/sbin")
DEFAULT_MANAGED_ROOT = "/opt/phpsys"
DEFAULT_SYSTEMD_ROOTS = (
    "/etc/systemd/system",
    "/lib/systemd/system",
    "/usr/lib/systemd/system",
)
DEFAULT_POOL_ROOTS = ("/etc/php", "/opt/phpsys")
DEFAULT_ISPCONFIG_MARKERS = (
    "/usr/local/ispconfig/server/lib/config.inc.php",
    "/usr/local/ispconfig/server",
    "/etc/apache2/sites-enabled/000-ispconfig.vhost",
    "/etc/apache2/sites-available/ispconfig.vhost",
    "/etc/nginx/sites-enabled/ispconfig.vhost",
    "/etc/nginx/sites-available/ispconfig.vhost",
)
BUILD_MANIFEST_NAMES = ("build.json", "phpsys-build.json")
BUILD_MANIFEST_SCHEMA = "phpsys-build/v1"
MAX_MANIFEST_BYTES = 128 * 1024
MAX_POOL_CONFIG_BYTES = 256 * 1024
SAFE_TIMEOUT_SECONDS = 6
MAX_SYSTEMD_VALUE_LENGTH = 512
SYSTEMD_ACTIVE_STATES = frozenset(
    {
        "active",
        "activating",
        "deactivating",
        "failed",
        "inactive",
        "reloading",
    }
)

Runner = Callable[..., subprocess.CompletedProcess[str]]
ExecutableChecker = Callable[[Path], bool]
PackageLookup = Callable[[Path], Optional[object]]
PathProbe = Callable[[Path], bool]
ServiceProbe = Callable[[str], Optional[Mapping[str, str]]]
ISPConfigUsageProbe = Callable[[str, str], object]


@dataclass(frozen=True)
class PackageEvidence:
    """Installed-package evidence obtained from the package database.

    This is intentionally about the installed package only.  It never uses an
    APT ``Candidate`` value, which may describe a package that is not installed.
    """

    package: str
    version: str
    status: str = "install ok installed"
    source: str = "dpkg"
    origin: Optional[str] = None

    def as_dict(self) -> dict[str, str]:
        evidence = {
            "package": self.package,
            "installed_version": self.version,
            "status": self.status,
            "source": self.source,
        }
        if self.origin:
            evidence["origin"] = self.origin
        return evidence


@dataclass(frozen=True)
class PHPCandidate:
    """A discovered PHP-like executable and its trust decision."""

    path: str
    canonical_path: str
    sapi: str
    discovered_from: str
    executable: bool
    provenance: str
    trust: str
    trust_reason: str
    evidence: tuple[dict[str, Any], ...] = ()

    @property
    def trusted(self) -> bool:
        return self.trust == "verified"

    def as_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "canonical_path": self.canonical_path,
            "sapi": self.sapi,
            "discovered_from": self.discovered_from,
            "executable": self.executable,
            "provenance": self.provenance,
            "trust": self.trust,
            "trust_reason": self.trust_reason,
            "evidence": [dict(item) for item in self.evidence],
            "execution": "allowed" if self.trusted else "not_allowed",
        }


def _safe_env() -> dict[str, str]:
    """Return a small environment without user-controlled PHP variables."""

    if os.name == "nt":
        # Windows is not a supported target for the manager yet, but keeping
        # this deterministic makes unit tests and accidental imports safe.
        return {"PATH": os.defpath, "LANG": "C", "LC_ALL": "C"}
    return {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
    }


def _run(binary: str, *args: str) -> subprocess.CompletedProcess[str]:
    """Run one explicitly trusted absolute binary with a minimal environment."""

    return subprocess.run(
        [binary, *args],
        capture_output=True,
        text=True,
        timeout=SAFE_TIMEOUT_SECONDS,
        check=False,
        env=_safe_env(),
        cwd="/" if os.name == "posix" else None,
    )


def _canonical(path: os.PathLike[str] | str) -> str:
    return os.path.realpath(os.path.abspath(os.fspath(path)))


def _is_under(path: os.PathLike[str] | str, root: os.PathLike[str] | str) -> bool:
    """Return whether *path* is below *root* without prefix confusion."""

    try:
        path_value = os.path.normcase(_canonical(path))
        root_value = os.path.normcase(_canonical(root))
        return os.path.commonpath((path_value, root_value)) == root_value
    except (OSError, ValueError):
        return False


def _sapi_for_name(name: str) -> Optional[str]:
    basename = Path(name).name
    if PHP_FPM_NAME.fullmatch(basename):
        return "fpm"
    if PHP_CGI_NAME.fullmatch(basename):
        return "cgi"
    if PHP_CLI_NAME.fullmatch(basename):
        return "cli"
    return None


def _candidate_paths(
    search_dirs: Iterable[str],
    path_env: Optional[str],
) -> list[tuple[str, str]]:
    """Collect names without deciding whether any candidate is executable."""

    found: list[tuple[str, str]] = []
    seen: set[str] = set()

    if path_env is None and os.name == "posix":
        path_env = os.environ.get("PATH", "")

    def add(path: str, source: str) -> None:
        sapi = _sapi_for_name(path)
        if sapi is None:
            return
        canonical = _canonical(path)
        key = os.path.normcase(canonical)
        if key in seen:
            return
        seen.add(key)
        found.append((path, source))

    which_php = shutil.which("php")
    if which_php:
        add(which_php, "PATH")

    roots = list(search_dirs)
    if path_env:
        roots.extend(item for item in path_env.split(os.pathsep) if item)

    for root_name in roots:
        root = Path(root_name)
        try:
            if not root.is_dir():
                continue
            for entry in root.iterdir():
                if entry.is_file() and _sapi_for_name(entry.name) is not None:
                    add(str(entry), "filesystem")

            # A phpsys current link is a directory, not a binary directory in
            # PATH.  These are the only bounded subdirectories we inspect.
            if root.name == "current" or _is_under(root, DEFAULT_MANAGED_ROOT):
                for relative in (Path("bin"), Path("sbin")):
                    subdirectory = root / relative
                    if not subdirectory.is_dir():
                        continue
                    for entry in subdirectory.iterdir():
                        if entry.is_file() and _sapi_for_name(entry.name) is not None:
                            add(str(entry), "managed_layout")
        except OSError:
            # An inaccessible search directory is a discovery fact, not a
            # reason to fail the whole inventory.
            continue
    return found


def candidate_binaries(
    search_dirs: Iterable[str] = DEFAULT_DIRS,
    *,
    path_env: Optional[str] = None,
) -> list[str]:
    """Find PHP-like paths without invoking any candidate."""

    return [path for path, _source in _candidate_paths(search_dirs, path_env)]


def _is_executable(path: Path) -> bool:
    try:
        return path.is_file() and (os.name != "posix" or os.access(path, os.X_OK))
    except OSError:
        return False


def _normalise_package(value: object) -> Optional[PackageEvidence]:
    if isinstance(value, PackageEvidence):
        return value
    if not isinstance(value, Mapping):
        return None
    package = str(value.get("package") or value.get("name") or "")
    version = str(value.get("version") or value.get("installed_version") or "")
    status = str(value.get("status") or "install ok installed")
    source = str(value.get("source") or "dpkg")
    origin_value = value.get("origin")
    origin = (
        origin_value.strip()
        if isinstance(origin_value, str) and origin_value.strip() and len(origin_value) <= 128
        else None
    )
    if not package or not version or not PACKAGE_NAME.fullmatch(package):
        return None
    if status != "install ok installed":
        return None
    return PackageEvidence(package, version, status, source, origin)


def _installed_dpkg_package(path: Path) -> Optional[PackageEvidence]:
    """Read installed ownership from dpkg, never from APT candidate state."""

    if os.name != "posix":
        return None
    dpkg_query = Path("/usr/bin/dpkg-query")
    if not _is_executable(dpkg_query):
        return None
    try:
        owner = _run(str(dpkg_query), "-S", str(path))
        if owner.returncode != 0:
            return None
        package = owner.stdout.split(":", 1)[0].strip()
        if not PACKAGE_NAME.fullmatch(package):
            return None
        details = _run(
            str(dpkg_query),
            "-W",
            "-f=${Status}\t${Version}\n",
            package,
        )
        if details.returncode != 0:
            return None
        line = details.stdout.strip()
        status, separator, version = line.partition("\t")
        if not separator or status != "install ok installed" or not version:
            return None
        return PackageEvidence(package, version)
    except (OSError, subprocess.TimeoutExpired):
        return None


def _is_sury(package: PackageEvidence) -> bool:
    value = f"{package.version} {package.source} {package.origin or ''}".lower()
    return "sury" in value or "deb.sury.org" in value


def _is_distribution(package: PackageEvidence) -> bool:
    """Require explicit distribution evidence; dpkg ownership alone is not it."""

    value = f"{package.version} {package.source} {package.origin or ''}".lower()
    return any(marker in value for marker in DISTRIBUTION_MARKERS) or bool(
        DEBIAN_RELEASE_VERSION.search(package.version)
    )


def _package_provenance(package: PackageEvidence) -> Optional[str]:
    # Surý wins when a version carries both an Ubuntu base marker and the
    # explicit Surý repository marker.
    if _is_sury(package):
        return "sury"
    if _is_distribution(package):
        return "distribution"
    return None


def _safe_manifest(data: Mapping[str, Any], manifest_path: Path) -> Optional[dict[str, Any]]:
    if data.get("schema") != BUILD_MANIFEST_SCHEMA:
        return None
    build_id = data.get("build_id")
    php_version = data.get("php_version")
    binary = data.get("binary")
    if not isinstance(build_id, str) or not re.fullmatch(r"[A-Za-z0-9._+-]{1,128}", build_id):
        return None
    if not isinstance(php_version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", php_version):
        return None
    if not isinstance(binary, str) or not binary or os.path.isabs(binary):
        return None

    safe_binary = _canonical(manifest_path.parent / binary)
    # The manifest must identify the exact executable that was discovered.
    # The caller checks this against the candidate canonical path.
    safe: dict[str, Any] = {
        "schema": BUILD_MANIFEST_SCHEMA,
        "build_id": build_id,
        "php_version": php_version,
        "binary": binary,
        "manifest_binary": safe_binary,
    }
    for key in ("abi", "target_os", "target_arch"):
        value = data.get(key)
        if isinstance(value, str) and len(value) <= 128:
            safe[key] = value
    sha256 = data.get("sha256")
    if isinstance(sha256, str) and SHA256.fullmatch(sha256):
        safe["sha256"] = sha256.lower()
    return safe


def _read_limited_text(path: Path, max_bytes: int) -> tuple[str, bool]:
    """Read at most ``max_bytes`` plus one byte, without exposing content."""

    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    return data[:max_bytes].decode("utf-8", errors="replace"), truncated


def _managed_build_manifest(
    binary: str,
    managed_root: str,
) -> Optional[dict[str, Any]]:
    """Return bounded, allow-listed build metadata for one binary.

    The result is deliberately not a trust decision.  The manifest may be
    useful for inventory display, but this phase has no independent integrity
    and ownership verifier for internal builds.
    """

    canonical_binary = _canonical(binary)
    root = _canonical(managed_root)
    if not _is_under(canonical_binary, root):
        return None
    current = Path(canonical_binary).parent
    root_path = Path(root)
    while _is_under(current, root):
        for manifest_name in BUILD_MANIFEST_NAMES:
            manifest_path = current / manifest_name
            try:
                if not manifest_path.is_file() or manifest_path.stat().st_size > MAX_MANIFEST_BYTES:
                    continue
                content, truncated = _read_limited_text(
                    manifest_path, MAX_MANIFEST_BYTES
                )
                if truncated:
                    continue
                data = json.loads(content)
                if not isinstance(data, Mapping):
                    continue
                safe = _safe_manifest(data, manifest_path)
                if safe is None or safe["manifest_binary"] != canonical_binary:
                    continue
                safe.pop("manifest_binary", None)
                safe["path"] = str(manifest_path)
                return safe
            except (OSError, UnicodeError, ValueError):
                continue
        if current == root_path:
            break
        current = current.parent
    return None


def _candidate(
    path: str,
    source: str,
    *,
    trusted_system_roots: Sequence[str],
    managed_root: str,
    package_lookup: PackageLookup,
    executable_checker: ExecutableChecker,
) -> PHPCandidate:
    canonical_path = _canonical(path)
    sapi = _sapi_for_name(path) or "unknown"
    executable = bool(executable_checker(Path(canonical_path)))
    evidence: list[dict[str, Any]] = []
    provenance = "unknown"
    trust = "unverified"
    trust_reason = "outside_trusted_origin"

    if _is_under(canonical_path, managed_root):
        manifest = _managed_build_manifest(canonical_path, managed_root)
        try:
            package = _normalise_package(package_lookup(Path(canonical_path)))
        except (OSError, PermissionError):
            package = None
        if manifest is not None and package is not None:
            # A managed manifest and an installed package claiming the same
            # binary are conflicting provenance, not permission to guess.
            evidence.extend(
                [
                    {"kind": "build_manifest", **manifest},
                    {"kind": "installed_package", **package.as_dict()},
                ]
            )
            return PHPCandidate(
                path=path,
                canonical_path=canonical_path,
                sapi=sapi,
                discovered_from=source,
                executable=executable,
                provenance="unknown",
                trust="unverified",
                trust_reason="conflicting_origin_evidence",
                evidence=tuple(evidence),
            )
        if manifest is None:
            trust_reason = "managed_build_evidence_missing"
        else:
            provenance = "managed_build"
            evidence.append({"kind": "build_manifest", **manifest})
            # A manifest located below the same managed tree is not an
            # independent integrity or ownership authority.  Keep it visible
            # as metadata, but never execute the binary in this phase.
            trust_reason = (
                "managed_build_integrity_unverified"
                if executable
                else "managed_build_not_executable"
            )
    elif any(_is_under(canonical_path, root) for root in trusted_system_roots):
        package: Optional[PackageEvidence]
        try:
            package = _normalise_package(package_lookup(Path(canonical_path)))
        except (OSError, PermissionError):
            package = None
            trust_reason = "package_evidence_unavailable"
        if package is None:
            if trust_reason != "package_evidence_unavailable":
                trust_reason = "installed_package_evidence_missing"
        else:
            evidence.append({"kind": "installed_package", **package.as_dict()})
            package_provenance = _package_provenance(package)
            if package_provenance is None:
                provenance = "unknown"
                trust_reason = "installed_package_origin_unproven"
            else:
                provenance = package_provenance
                trust_reason = "installed_package_origin"
                if executable:
                    trust = "verified"
                else:
                    trust_reason = "installed_origin_but_not_executable"

    return PHPCandidate(
        path=path,
        canonical_path=canonical_path,
        sapi=sapi,
        discovered_from=source,
        executable=executable,
        provenance=provenance,
        trust=trust,
        trust_reason=trust_reason,
        evidence=tuple(evidence),
    )


def _sections(output: str) -> dict[str, list[str]]:
    """Parse the sectioned output of ``php -m``."""

    sections: dict[str, list[str]] = {}
    current = ""
    for line in output.splitlines():
        value = line.strip()
        if value.startswith("[") and value.endswith("]"):
            current = value[1:-1]
            sections.setdefault(current, [])
        elif current and value:
            sections[current].append(value)
    return sections


def _ini_output(output: str) -> dict[str, str]:
    ini: dict[str, str] = {}
    for line in output.splitlines():
        if ":" in line:
            label, value = line.split(":", 1)
            ini[label.strip()] = value.strip()
    return ini


def _abi_output(output: str) -> dict[str, str]:
    """Keep only PHP ABI fields from ``php -i``; never expose phpinfo text."""

    labels = {
        "PHP API": "php_api",
        "PHP Extension": "php_extension_build",
        "PHP Extension Build": "php_extension_build",
        "Zend Extension": "zend_extension_build",
        "Zend Extension Build": "zend_extension_build",
        "extension_dir": "extension_dir",
    }
    abi: dict[str, str] = {}
    for line in output.splitlines():
        label, separator, raw_value = line.partition("=>")
        if not separator:
            continue
        target = labels.get(label.strip())
        if target is None:
            continue
        value = raw_value.split("=>", 1)[0].strip()
        if not value or len(value) > MAX_SYSTEMD_VALUE_LENGTH:
            continue
        if target == "php_api" and not re.fullmatch(r"\d{4,16}", value):
            continue
        if target.endswith("_build") and not re.fullmatch(
            r"(?:API)?\d{4,16}(?:,[A-Za-z0-9_.-]+)*", value
        ):
            continue
        if target == "extension_dir" and not value.startswith("/"):
            continue
        abi[target] = value
    return abi


def _command_error(result: subprocess.CompletedProcess[str], operation: str) -> str:
    # Do not echo arbitrary command output: PHP configuration output may
    # contain paths or values that are not appropriate for inventory JSON.
    if result.returncode:
        return f"{operation}_failed_{result.returncode}"
    return f"{operation}_unusable_output"


def _fastcgi_ini(output: str, sapi: str) -> dict[str, str]:
    """Keep only configuration paths from the verified CGI or FPM phpinfo format."""
    wanted = ("Loaded Configuration File", "Scan this dir for additional .ini files")
    values = {}
    if sapi == "fpm":
        if not re.search(r"(?m)^Server API\s*=>\s*FPM/FastCGI\s*$", output):
            return values
        rows = (line.split("=>", 1) for line in output.splitlines() if "=>" in line)
    else:
        rows = (
            (unescape(label), unescape(value))
            for label, value in re.findall(
                r'<td class="e">([^<]+)</td><td class="v">([^<]+)</td>', output
            )
        )
    for label, raw in rows:
        value = raw.strip()
        if label.strip() in wanted and value.startswith("/") and value.isprintable() and len(value) <= 512:
            target = ("Scan for additional .ini files in" if label.strip() == wanted[1] else wanted[0])
            values[target] = value
    return values


def inspect_candidate(
    candidate: PHPCandidate,
    *,
    runner: Runner = _run,
) -> dict[str, Any]:
    """Inspect one verified binary; refuse unverified candidates."""

    result: dict[str, Any] = {
        "binary": candidate.path,
        "canonical_binary": candidate.canonical_path,
        "sapi": candidate.sapi,
        "provenance": candidate.provenance,
        "provenance_evidence": [dict(item) for item in candidate.evidence],
        "executed": False,
    }
    if not candidate.trusted:
        result.update(
            {
                "status": "unverified",
                "error": "candidate_not_verified",
                "trust_reason": candidate.trust_reason,
            }
        )
        return result

    try:
        version = runner(candidate.canonical_path, "-v")
        result["executed"] = True
        if version.returncode:
            result.update({"status": "error", "error": _command_error(version, "version")})
            return result
        version_text = f"{version.stdout}\n{version.stderr}"
        match = PHP_VERSION.search(version_text)
        if not match:
            result.update({"status": "error", "error": "version_unparseable"})
            return result
        result["version"] = match.group(1)

        # Neither server SAPI starts a daemon or runs a request here.
        if candidate.sapi in ("fpm", "cgi"):
            arguments = ("-i",) if candidate.sapi == "fpm" else ("-q", "-i")
            info = runner(candidate.canonical_path, *arguments)
            ini = _fastcgi_ini(info.stdout, candidate.sapi) if not info.returncode else {}
            result.update(
                {
                    "status": "observed",
                    "inspection": "version_and_ini" if ini else "version_only",
                    "modules": {"state": "not_collected"},
                    "ini": ini or {"state": "not_collected"},
                    "abi": {"state": "not_collected"},
                }
            )
            return result

        modules = runner(candidate.canonical_path, "-m")
        if modules.returncode:
            result.update({"status": "error", "error": _command_error(modules, "modules")})
            return result
        abi = runner(candidate.canonical_path, "-i")
        ini = runner(candidate.canonical_path, "--ini")
        if ini.returncode:
            result.update({"status": "error", "error": _command_error(ini, "ini")})
            return result
        if abi.returncode:
            abi_value: dict[str, Any] = {
                "state": "unavailable",
                "reason": _command_error(abi, "abi"),
            }
        else:
            parsed_abi = _abi_output(abi.stdout)
            abi_value = parsed_abi or {
                "state": "unavailable",
                "reason": "abi_unparseable",
            }
        result.update(
            {
                "status": "observed",
                "modules": _sections(modules.stdout),
                "abi": abi_value,
                "ini": _ini_output(ini.stdout),
            }
        )
    except (OSError, subprocess.TimeoutExpired):
        result.update({"status": "error", "error": "runner_failed"})
    return result


def inspect_cli(
    binary: str | PHPCandidate,
    *,
    runner: Runner = _run,
) -> dict[str, Any]:
    """Compatibility wrapper that cannot execute a raw, unverified path."""

    if isinstance(binary, PHPCandidate):
        candidate = binary
    else:
        candidate = PHPCandidate(
            path=str(binary),
            canonical_path=_canonical(binary),
            sapi="cli",
            discovered_from="direct_argument",
            executable=False,
            provenance="unknown",
            trust="unverified",
            trust_reason="direct_path_requires_explicit_origin",
        )
    return inspect_candidate(candidate, runner=runner)


def _version_from_name(name: str) -> Optional[str]:
    match = PHP_VERSION_FROM_NAME.search(name)
    if not match:
        return None
    return next((group for group in match.groups() if group), None)


def _normalise_systemd_observation(
    values: Mapping[str, object],
) -> Optional[dict[str, str]]:
    """Keep only bounded, non-content systemd state properties."""

    properties = {
        "LoadState": "load_state",
        "ActiveState": "active_state",
        "SubState": "sub_state",
        "UnitFileState": "unit_file_state",
        "FragmentPath": "fragment_path",
    }
    observation: dict[str, str] = {}
    for source, target in properties.items():
        value = values.get(source)
        if value is None:
            value = values.get(target)
        if not isinstance(value, str):
            continue
        value = value.strip()
        if value and len(value) <= MAX_SYSTEMD_VALUE_LENGTH:
            observation[target] = value
    return observation or None


def _parse_systemd_show(output: str) -> Optional[dict[str, str]]:
    values: dict[str, str] = {}
    for line in output.splitlines():
        key, separator, value = line.partition("=")
        if separator and key in {
            "LoadState",
            "ActiveState",
            "SubState",
            "UnitFileState",
            "FragmentPath",
        }:
            values[key] = value
    return _normalise_systemd_observation(values)


def observe_fpm_service(unit: str) -> Optional[dict[str, str]]:
    """Read the allow-listed state of a single PHP-FPM systemd unit."""
    """Read selected systemd properties without starting or changing a unit."""

    if os.name != "posix":
        return None
    systemctl = next(
        (
            path
            for path in (Path("/usr/bin/systemctl"), Path("/bin/systemctl"))
            if _is_executable(path)
        ),
        None,
    )
    if systemctl is None:
        return None
    try:
        result = _run(
            str(systemctl),
            "show",
            unit,
            "--no-pager",
            "--property=LoadState,ActiveState,SubState,UnitFileState,FragmentPath",
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode:
        return None
    return _parse_systemd_show(result.stdout)


def discover_fpm_services(
    systemd_roots: Iterable[str] = DEFAULT_SYSTEMD_ROOTS,
    *,
    service_probe: Optional[ServiceProbe] = None,
) -> list[dict[str, Any]]:
    """List PHP-FPM units and selected live state without changing systemd."""

    services: list[dict[str, Any]] = []
    seen: set[str] = set()
    probe = service_probe or observe_fpm_service
    for root_name in systemd_roots:
        root = Path(root_name)
        try:
            if not root.is_dir():
                continue
            for unit in root.rglob("*.service"):
                if not unit.is_file() or not PHP_FPM_NAME.fullmatch(unit.stem):
                    continue
                canonical = _canonical(unit)
                if canonical in seen:
                    continue
                seen.add(canonical)
                try:
                    observation = probe(unit.name)
                    probe_error = False
                except Exception:
                    observation = None
                    probe_error = True
                active_state = observation.get("active_state") if observation else None
                state = (
                    active_state
                    if active_state in SYSTEMD_ACTIVE_STATES
                    else "unknown"
                )
                item: dict[str, Any] = {
                    "unit": unit.name,
                    "path": str(unit),
                    "canonical_path": canonical,
                    "php_version": _version_from_name(unit.stem),
                    "state": state,
                    "state_source": (
                        "systemd_show"
                        if observation
                        else "systemd_probe_failed"
                        if probe_error
                        else "systemd_probe_unavailable"
                    ),
                    "management_owner": "unknown",
                    "read_only": True,
                }
                if observation:
                    item["systemd_observation"] = observation
                services.append(item)
        except OSError:
            continue
    return sorted(services, key=lambda item: item["unit"])


def _pool_owner(path: Path, content: str) -> tuple[str, str]:
    if "BEGIN SYSAPPS PHP MANAGED" in content:
        return "sys_apps", "explicit_sysapps_marker"
    if _is_under(path, "/usr/local/ispconfig"):
        return "ispconfig", "path_under_ispconfig"
    return "unknown", "no_explicit_owner_evidence"


def _pool_sections(content: str) -> tuple[tuple[str, str], ...]:
    headers = list(re.finditer(r"(?m)^[ \t]*\[([^\]\r\n]+)\][ \t]*\r?$", content))
    if not headers:
        return (("unknown", content),)
    return tuple(
        (header[1].strip(), content[header.end():headers[index + 1].start() if index + 1 < len(headers) else len(content)])
        for index, header in enumerate(headers)
    )


def _pool_listen_endpoint(content: str) -> dict[str, str]:
    """Extract only a safe FPM listen endpoint, never the pool content."""

    for line in content.splitlines():
        line = line.split(";", 1)[0]
        match = re.match(r"^\s*listen\s*=\s*(\S+)\s*$", line)
        if not match:
            continue
        value = match.group(1).strip()
        if re.fullmatch(r"/[^\s]{1,511}", value) or re.fullmatch(
            r"@[^\s]{1,511}", value
        ):
            return {"state": "observed", "kind": "unix_socket", "path": value}
        if re.fullmatch(r"[A-Za-z0-9_.:-]{1,512}", value):
            return {"state": "observed", "kind": "tcp", "address": value}
    return {"state": "not_observed"}


def _normalise_ispconfig_usage(value: object) -> dict[str, Any]:
    """Accept only a small, count-based result from an authorized read-only provider."""

    if not isinstance(value, Mapping) or value.get("state") != "confirmed":
        return {
            "state": "unknown",
            "reason": "invalid_usage_evidence",
        }
    server_php_id = value.get("server_php_id")
    web_count = value.get("web_count")
    if (
        isinstance(server_php_id, bool)
        or not isinstance(server_php_id, int)
        or server_php_id <= 0
        or isinstance(web_count, bool)
        or not isinstance(web_count, int)
        or web_count < 0
    ):
        return {
            "state": "unknown",
            "reason": "invalid_usage_evidence",
        }
    return {
        "state": "confirmed",
        "authority": "authorized_read_only_provider",
        "server_php_id": server_php_id,
        "web_count": web_count,
    }


def _summarise_ispconfig_usage(
    pools: Sequence[Mapping[str, Any]],
    *,
    ispconfig_confirmed: bool,
    provider_configured: bool,
) -> dict[str, Any]:
    confirmed = [
        item["ispconfig_usage"]
        for item in pools
        if isinstance(item.get("ispconfig_usage"), Mapping)
        and item["ispconfig_usage"].get("state") == "confirmed"
    ]
    if confirmed:
        by_server_php_id: dict[str, dict[str, int]] = {}
        for usage in confirmed:
            key = str(usage["server_php_id"])
            summary = by_server_php_id.setdefault(
                key,
                {"pool_count": 0, "web_count": 0},
            )
            summary["pool_count"] += 1
            summary["web_count"] += usage["web_count"]
        return {
            "state": "collected",
            "source": "authorized_read_only_provider",
            "by_server_php_id": by_server_php_id,
        }
    if provider_configured and ispconfig_confirmed:
        return {
            "state": "unknown",
            "reason": "usage_provider_returned_no_confirmed_mapping",
        }
    if not ispconfig_confirmed:
        return {
            "state": "not_collected",
            "reason": "ispconfig_not_confirmed",
        }
    return {
        "state": "not_collected",
        "reason": "no_authorized_read_only_provider",
    }


def discover_fpm_pools(
    pool_roots: Iterable[str] = DEFAULT_POOL_ROOTS,
    *,
    usage_probe: Optional[ISPConfigUsageProbe] = None,
) -> list[dict[str, Any]]:
    """Read pool metadata and optional count-based ISPConfig observations."""

    pools: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for root_name in pool_roots:
        root = Path(root_name)
        try:
            if not root.is_dir():
                continue
            for config in root.rglob("*.conf"):
                if config.parent.name not in {"pool.d", "php-fpm.d"} or not config.is_file():
                    continue
                canonical = _canonical(config)
                try:
                    content, truncated = _read_limited_text(
                        config, MAX_POOL_CONFIG_BYTES
                    )
                    read_error = "pool_config_truncated" if truncated else None
                except OSError:
                    content = ""
                    read_error = "pool_config_unreadable"
                owner, owner_reason = _pool_owner(config, content)
                version = None
                for parent in config.parents:
                    match = re.fullmatch(r"\d+\.\d+", parent.name)
                    if match:
                        version = parent.name
                        break
                for name, section in _pool_sections(content):
                    if name.lower() == "global":
                        continue
                    key = (canonical, name)
                    if key in seen:
                        continue
                    seen.add(key)
                    if usage_probe is None:
                        ispconfig_usage: dict[str, Any] = {
                            "state": "not_collected",
                            "reason": "no_authorized_read_only_provider",
                        }
                    else:
                        try:
                            ispconfig_usage = _normalise_ispconfig_usage(
                                usage_probe(canonical, name)
                            )
                        except Exception:
                            ispconfig_usage = {
                                "state": "unknown",
                                "reason": "usage_probe_failed",
                            }
                    item: dict[str, Any] = {
                        "name": name,
                        "config": str(config),
                        "canonical_config": canonical,
                        "php_version": version,
                        "management_owner": owner,
                        "ownership_evidence": owner_reason,
                        "ispconfig_usage": ispconfig_usage,
                        "listen": _pool_listen_endpoint(section) if read_error is None else {},
                        "configuration_read": {
                            "mode": "bounded_metadata_only",
                            "max_bytes": MAX_POOL_CONFIG_BYTES,
                            "content_exposed": False,
                        },
                        "read_only": True,
                    }
                    if read_error:
                        item["read_error"] = read_error
                    pools.append(item)
        except OSError:
            continue
    return sorted(pools, key=lambda item: (item["config"], item["name"]))


def _default_path_probe(path: Path) -> bool:
    try:
        path.stat()
        return True
    except FileNotFoundError:
        return False


def detect_ispconfig(
    marker_paths: Iterable[str] = DEFAULT_ISPCONFIG_MARKERS,
    *,
    path_probe: Optional[PathProbe] = None,
) -> dict[str, Any]:
    """Detect ISPConfig with an explicit three-state result.

    ``unknown`` is sticky on any probe error.  It is never converted into a
    standalone/sys_apps ownership decision.
    """

    paths = [Path(item) for item in marker_paths]
    if path_probe is None and os.name != "posix":
        return {
            "state": "unknown",
            "reason": "non_posix_platform",
            "checked_paths": [str(path) for path in paths],
            "present_paths": [],
            "errors": [],
            "read_only": True,
        }

    probe = path_probe or _default_path_probe
    present: list[str] = []
    errors: list[dict[str, str]] = []
    for path in paths:
        try:
            if probe(path):
                present.append(str(path))
        except (OSError, PermissionError):
            errors.append({"path": str(path), "error": "probe_failed"})

    if errors:
        state = "unknown"
        reason = "marker_probe_failed"
    elif present:
        state = "confirmed-present"
        reason = "known_marker_present"
    else:
        state = "confirmed-absent"
        reason = "known_markers_absent"
    return {
        "state": state,
        "reason": reason,
        "checked_paths": [str(path) for path in paths],
        "present_paths": present,
        "errors": errors,
        "authority": "ispconfig" if state == "confirmed-present" else "unknown",
        "web_pool_usage": {
            "state": "not_collected",
            "reason": "no_db_or_api_access_in_read_only_phase",
        },
        "read_only": True,
    }


def discover_php(
    search_dirs: Iterable[str] = DEFAULT_DIRS,
    *,
    path_env: Optional[str] = None,
    trusted_system_roots: Sequence[str] = DEFAULT_TRUSTED_SYSTEM_ROOTS,
    managed_root: str = DEFAULT_MANAGED_ROOT,
    package_lookup: PackageLookup = _installed_dpkg_package,
    executable_checker: ExecutableChecker = _is_executable,
    runner: Runner = _run,
    systemd_roots: Iterable[str] = DEFAULT_SYSTEMD_ROOTS,
    service_probe: Optional[ServiceProbe] = None,
    pool_roots: Iterable[str] = DEFAULT_POOL_ROOTS,
    ispconfig_marker_paths: Iterable[str] = DEFAULT_ISPCONFIG_MARKERS,
    ispconfig_path_probe: Optional[PathProbe] = None,
    ispconfig_usage_probe: Optional[ISPConfigUsageProbe] = None,
) -> dict[str, Any]:
    """Return a read-only inventory with unverified candidates kept as data."""

    candidate_items = _candidate_paths(search_dirs, path_env)
    candidates = [
        _candidate(
            path,
            source,
            trusted_system_roots=trusted_system_roots,
            managed_root=managed_root,
            package_lookup=package_lookup,
            executable_checker=executable_checker,
        )
        for path, source in candidate_items
    ]
    installations = [
        inspect_candidate(candidate, runner=runner)
        for candidate in candidates
        if candidate.trusted
    ]
    candidate_metadata = [candidate.as_dict() for candidate in candidates]
    unverified = [item for item in candidate_metadata if item["trust"] != "verified"]
    by_sapi: dict[str, dict[str, Any]] = {}
    for sapi in ("cli", "cgi", "fpm"):
        sapi_candidates = [item for item in candidate_metadata if item["sapi"] == sapi]
        sapi_installations = [item for item in installations if item["sapi"] == sapi]
        by_sapi[sapi] = {
            "candidates": sapi_candidates,
            "installations": sapi_installations,
        }

    ispconfig = detect_ispconfig(
        ispconfig_marker_paths,
        path_probe=ispconfig_path_probe,
    )
    ispconfig_confirmed = ispconfig["state"] == "confirmed-present"
    pools = discover_fpm_pools(
        pool_roots,
        usage_probe=ispconfig_usage_probe if ispconfig_confirmed else None,
    )
    ispconfig["web_pool_usage"] = _summarise_ispconfig_usage(
        pools,
        ispconfig_confirmed=ispconfig_confirmed,
        provider_configured=ispconfig_usage_probe is not None,
    )
    return {
        "schema": "phpsys-inventory/v2",
        "read_only": True,
        # Kept for the initial CLI contract.  ``sapis`` carries the explicit
        # CLI/CGI/FPM split without claiming CLI data is FPM data.
        "scope": "cli",
        "sapis": by_sapi,
        "candidates": candidate_metadata,
        "installations": installations,
        "unverified_candidates": unverified,
        "services": discover_fpm_services(
            systemd_roots,
            service_probe=service_probe,
        ),
        "pools": pools,
        "ispconfig": ispconfig,
        "configuration_policy": {
            "web_and_per_website_pool_owner": (
                "ispconfig"
                if ispconfig["state"] == "confirmed-present"
                else "unknown"
            ),
            "standalone_mode": "disabled",
            "sys_apps_configuration": "proposal-only-read-only",
            "writes_performed": False,
            "dbispconfig_access": False,
            "service_control": False,
            "package_installation": False,
        },
    }


def as_json(inventory: dict[str, Any]) -> str:
    return json.dumps(inventory, indent=2, ensure_ascii=False, sort_keys=True)
