"""Review and explicitly apply APT changes for one PHP series."""

from collections.abc import Callable
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from .extension_templates import EXTENSIONS, TemplateAvailability


_SERIES = re.compile(r"[1-9][0-9]?\.[0-9]{1,2}")
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.:~-]*")
_VERSION = re.compile(r"[A-Za-z0-9.+:~_-]+")
_HISTORY = Path("/etc/jb_sys_apps/php-package-history")


@dataclass(frozen=True)
class AptSeries:
    series: str
    installed: dict[str, str]
    candidates: dict[str, str]
    repositories: frozenset[str] = frozenset()

    @property
    def modules(self) -> tuple[str, ...]:
        return tuple(f"php{self.series}-{module}" for module in EXTENSIONS)


    def package(self, extension: str) -> str:
        return f"php{self.series}-{extension}"

    @property
    def unavailable(self) -> dict[str, TemplateAvailability]:
        available = self.installed.keys() | (self.candidates.keys() & self.repositories)
        return {
            extension: TemplateAvailability.NO_REPOSITORY_CANDIDATE
            for extension in EXTENSIONS if self.package(extension) not in available
        }


@dataclass(frozen=True)
class AptTransaction:
    """APT invocation and the exact simulation reviewed by the operator."""

    series: str
    arguments: tuple[str, ...]
    operations: tuple[str, ...]
    expected: tuple[tuple[str, str | None], ...]
    baseline: tuple[tuple[str, str], ...]


def _run(*args: str, ok: tuple[int, ...] = (0,)) -> str:
    result = subprocess.run(args, env={"PATH": os.defpath, "LC_ALL": "C"},
                            capture_output=True, text=True, timeout=12, check=False)
    if result.returncode not in ok:
        raise ValueError(f"{args[0].rsplit('/', 1)[-1]} did not complete successfully")
    return result.stdout


def read_apt_series(series: str) -> AptSeries:
    """Read one series with candidates for both installed and selectable packages."""
    return read_apt_series_batch((series,), include_extensions=True)[series]


def read_apt_series_batch(
    series: tuple[str, ...], *, include_extensions: bool = False,
) -> dict[str, AptSeries]:
    """Read installed package status and repository candidates in one cache pass."""
    if not series:
        return {}
    if any(not _SERIES.fullmatch(version) for version in series):
        raise ValueError("Invalid PHP series")
    packages: dict[str, dict[str, str]] = {f"php{version}": {} for version in series}
    patterns = tuple(pattern for name in packages for pattern in (name, f"{name}-*"))
    for line in _run("/usr/bin/dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\t${Version}\n",
                     *patterns, ok=(0, 1)).splitlines():
        name, sep, values = line.partition("\t")
        status, _, version = values.partition("\t")
        metapackage = name.partition("-")[0]
        if (sep and metapackage in packages
                and _PACKAGE.fullmatch(name) and status.startswith("ii") and _VERSION.fullmatch(version)):
            packages[metapackage][name] = version
    extensions = (*EXTENSIONS, "cli", "common", "fpm", "cgi") if include_extensions else ()
    requested = {name: installed.keys() | {f"{name}-{suffix}" for suffix in extensions}
                 for name, installed in packages.items()}
    candidates, repositories = _repository_candidates(tuple(sorted(set().union(*requested.values()))))
    result = {}
    for version in series:
        name = f"php{version}"
        keys = requested[name]
        result[version] = AptSeries(version, packages[name],
                                    {key: candidates[key] for key in keys & candidates.keys()},
                                    frozenset(keys & repositories))
    return result


def _repository_candidates(names: tuple[str, ...]) -> tuple[dict[str, str], frozenset[str]]:
    if not names:
        return {}, frozenset()
    candidates: dict[str, str] = {}
    requested = set(names)
    current = ""
    for line in _run("/usr/bin/apt-cache", "policy", *names).splitlines():
        if line.endswith(":") and not line.startswith(" "):
            current = line[:-1]
        if current in requested and line.lstrip().startswith("Candidate: "):
            candidate = line.split(":", 1)[1].strip()
            if _VERSION.fullmatch(candidate):
                candidates[current] = candidate
    repositories = set()
    for line in _run("/usr/bin/apt-cache", "madison", *names).splitlines():
        parts = [part.strip() for part in line.split("|", 2)]
        if len(parts) == 3 and parts[0] in candidates and candidates[parts[0]] == parts[1] and parts[2]:
            repositories.add(parts[0])
    return candidates, frozenset(repositories)


def available_apt_cli_versions() -> dict[str, str]:
    """Return repository-backed cached versions for versioned PHP CLI packages."""
    names = tuple(sorted({
        name for name in _run("/usr/bin/apt-cache", "pkgnames", "php").splitlines()
        if re.fullmatch(r"php[1-9][0-9]?\.[0-9]{1,2}-cli", name)
    }))
    candidates, repositories = _repository_candidates(names)
    return {name: candidates[name] for name in sorted(repositories)}


def update_summary(snapshot: AptSeries) -> str:
    """Distinguish a higher candidate from an installed-only local APT record."""
    package = f"php{snapshot.series}-cli"
    installed = snapshot.installed.get(package)
    if not installed:
        return "No APT CLI package installed"
    candidate = snapshot.candidates.get(package)
    if not candidate or package not in snapshot.repositories:
        return f"{installed} | no candidate source in APT cache"
    if installed == candidate:
        return f"{installed} | current in APT cache"
    result = subprocess.run(
        ["/usr/bin/dpkg", "--compare-versions", installed, "lt", candidate],
        capture_output=True, timeout=3, check=False,
    )
    if result.returncode == 0:
        return f"{installed} -> {candidate} | upgrade available in APT cache"
    return f"{installed} | cached candidate {candidate}"


def _review(snapshot: AptSeries, pins: dict[str, str], remove: set[str], *, upgrade: bool) -> AptTransaction:
    options = ["--no-install-recommends"]
    if not remove:
        options.append("--no-remove")
    if upgrade:
        options.append("--only-upgrade")
    arguments = (
        "/usr/bin/apt-get", *options, "install",
        *(f"{name}={version}" for name, version in sorted(pins.items())),
        *(f"{name}-" for name in sorted(remove)),
    )
    expected = (*sorted(pins.items()), *((name, None) for name in sorted(remove)))
    output = _run(arguments[0], "--simulate", *arguments[1:]) if expected else ""
    operations = []
    seen = set()
    for line in output.splitlines():
        parts = line.split()
        if not parts or parts[0] not in ("Inst", "Remv"):
            continue
        if len(parts) < 2 or not _PACKAGE.fullmatch(parts[1]):
            raise ValueError("Unrecognised APT solver output")
        kind, name = parts[:2]
        seen.add((kind, name))
        if kind == "Remv":
            if name not in remove:
                raise ValueError(f"APT would remove an unrequested package: {name}")
            operations.append(f"Remove {name}")
            continue
        match = re.search(r"\(([A-Za-z0-9.+:~_-]+)(?:\s|\))", line)
        if match is None:
            raise ValueError(f"APT did not report a version for {name}")
        version = match[1]
        if name in pins and version != pins[name]:
            raise ValueError(f"APT selected a different version for {name}")
        if upgrade and (name not in snapshot.installed or name not in pins):
            raise ValueError(f"APT would change an unrequested dependency: {name}")
        operations.append(f"Install or upgrade {name} to {version}")
    if any((("Inst" if version is not None else "Remv"), name) not in seen
           for name, version in expected):
        raise ValueError("APT did not include every requested change")
    if len(operations) > 160:
        raise ValueError("APT transaction too large for PHP review")
    return AptTransaction(snapshot.series, arguments, tuple(operations), tuple(expected),
                          tuple(sorted(snapshot.installed.items())))


def review_module_changes(snapshot: AptSeries, selected: set[str]) -> AptTransaction:
    """Build and simulate an exact module selection, including dependency effects."""
    allowed = set(snapshot.modules)
    if not selected <= allowed:
        raise ValueError("Invalid PHP module selection")
    installed = allowed & snapshot.installed.keys()
    add, remove = selected - installed, installed - selected
    if not add <= (snapshot.candidates.keys() & snapshot.repositories):
        raise ValueError("No cached repository candidate for: "
                         + ", ".join(sorted(add - (snapshot.candidates.keys() & snapshot.repositories))))
    return _review(snapshot, {name: snapshot.candidates[name] for name in add}, remove, upgrade=False)


def cached_upgrade_pins(snapshot: AptSeries) -> dict[str, str]:
    """Find higher, repository-backed candidates for the exact installed packages."""
    pins = {}
    for name, current in snapshot.installed.items():
        candidate = snapshot.candidates.get(name)
        if not candidate or name not in snapshot.repositories or candidate == current:
            continue
        result = subprocess.run(
            ["/usr/bin/dpkg", "--compare-versions", current, "lt", candidate],
            timeout=3, capture_output=True, check=False,
        )
        if result.returncode == 0:
            pins[name] = candidate
        elif result.returncode != 1:
            raise ValueError("dpkg could not compare installed and cached PHP versions")
    return pins


def review_upgrade(snapshot: AptSeries) -> AptTransaction:
    """Only upgrade installed packages in this PHP series with a higher candidate."""
    return _review(snapshot, cached_upgrade_pins(snapshot), set(), upgrade=True)


class AptModuleError(ValueError):
    """The package manager changed the host but the expected modules could not be verified."""


def verify_added_modules(transaction: AptTransaction, installed: dict[str, str], backup: Path) -> None:
    """Check new PHP packages only. An upgrade may intentionally keep existing modules disabled."""
    from .discovery import _installed_dpkg_package
    from .managed_install import ManagedInstallError, module_names
    from .managed_inventory import _protected
    from .module_probe import _modules

    series = transaction.series
    baseline = dict(transaction.baseline)
    requested = tuple(name.removeprefix(f"php{series}-") for name, version in transaction.expected
                      if version and name not in baseline and name.startswith(f"php{series}-"))
    if not requested:
        return
    required = {name.lower() for name in module_names(requested)}
    failures: list[str] = []
    checked = 0
    for sapi, path in (("cli", f"/usr/bin/php{series}"), ("fpm", f"/usr/sbin/php-fpm{series}"),
                       ("cgi", f"/usr/bin/php-cgi{series}")):
        package = f"php{series}-{sapi}"
        if package not in installed:
            continue
        checked += 1
        binary = Path(path)
        try:
            owner = _installed_dpkg_package(binary)
            if not owner or owner.package != package or not _protected(binary, stat.S_IFREG):
                raise ManagedInstallError("apt_runtime")
            missing = required - set(_modules(binary, ()))
        except (ManagedInstallError, OSError, subprocess.SubprocessError):
            missing = required
        if missing:
            failures.append(f"{sapi.upper()} · {', '.join(sorted(missing))}")
    if not checked or failures:
        detail = " / ".join(failures) if checked else ", ".join(requested)
        raise AptModuleError(f"PHP {series} · {detail} · {backup}")


def apply_reviewed_transaction(transaction: AptTransaction, rebuild: Callable[[], AptTransaction]) -> Path:
    """Revalidate the approved simulation, save the baseline, and run interactive APT."""
    if os.name != "posix" or os.geteuid() != 0:
        raise ValueError("Applying the plan requires a root SysApps session")
    if transaction.series == "8.2":
        from .apt_transition import transition_present
        if transition_present():
            raise ValueError("Restore the distribution FPM runtime before changing its APT packages")
    if not transaction.operations:
        raise ValueError("The reviewed plan is empty")
    if transaction != rebuild():
        raise ValueError("The package state or APT simulation changed; review a fresh plan")
    _HISTORY.mkdir(mode=0o700, exist_ok=True)
    history = _HISTORY.lstat()
    if not stat.S_ISDIR(history.st_mode) or history.st_uid != 0 or history.st_mode & 0o077:
        raise ValueError("PHP package history must be a root-owned private directory")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix=f"php{transaction.series}-",
                                     suffix=".tsv", dir=_HISTORY, delete=False) as output:
        for name, version in transaction.baseline:
            output.write(f"{name}\t{version}\n")
        output.flush()
        os.fsync(output.fileno())
        backup = Path(output.name)
    print(f"Installed package list saved to {backup}", flush=True)
    # Keep APT's interactive confirmation and its normal package-manager locking.
    code = subprocess.run(transaction.arguments, check=False).returncode
    if code != 0:
        raise ValueError(f"APT returned {code}; check package state. Package list: {backup}")
    current = read_apt_series(transaction.series).installed
    if any(current.get(name) != version for name, version in transaction.expected):
        raise ValueError(f"Expected package changes could not be verified. Package list: {backup}")
    verify_added_modules(transaction, current, backup)
    return backup
