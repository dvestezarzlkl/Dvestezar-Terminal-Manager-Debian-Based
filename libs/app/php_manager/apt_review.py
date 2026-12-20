"""Read-only package choices and APT solver previews for one PHP series."""

from dataclasses import dataclass
import os
import re
import subprocess


_SERIES = re.compile(r"[1-9][0-9]?\.[0-9]{1,2}")
_MODULES = ("bcmath", "curl", "gd", "imagick", "intl", "mbstring", "memcached",
            "mysql", "opcache", "redis", "sqlite3", "xml", "zip")
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.:~-]*")
_VERSION = re.compile(r"[A-Za-z0-9.+:~_-]+")


@dataclass(frozen=True)
class AptSeries:
    series: str
    installed: dict[str, str]
    candidates: dict[str, str]
    repositories: frozenset[str] = frozenset()

    @property
    def modules(self) -> tuple[str, ...]:
        return tuple(f"php{self.series}-{module}" for module in _MODULES)


def _run(*args: str, ok: tuple[int, ...] = (0,)) -> str:
    result = subprocess.run(args, env={"PATH": os.defpath, "LC_ALL": "C"},
                            capture_output=True, text=True, timeout=12, check=False)
    if result.returncode not in ok:
        raise ValueError(f"{args[0].rsplit('/', 1)[-1]} did not complete successfully")
    return result.stdout


def read_apt_series(series: str) -> AptSeries:
    """Read installed packages and candidates from the existing package cache."""
    if not _SERIES.fullmatch(series):
        raise ValueError("Invalid PHP series")
    prefix = f"php{series}-"
    installed: dict[str, str] = {}
    for line in _run("/usr/bin/dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\t${Version}\n",
                     f"{prefix}*", ok=(0, 1)).splitlines():
        name, sep, values = line.partition("\t")
        status, _, version = values.partition("\t")
        if sep and name.startswith(prefix) and _PACKAGE.fullmatch(name) and status.startswith("ii") and _VERSION.fullmatch(version):
            installed[name] = version
    names = [f"{prefix}{suffix}" for suffix in (*_MODULES, "cli", "common", "fpm", "cgi")]
    candidates: dict[str, str] = {}
    current = ""
    for line in _run("/usr/bin/apt-cache", "policy", *names).splitlines():
        if line.endswith(":") and not line.startswith(" "):
            current = line[:-1]
        if current in names and line.lstrip().startswith("Candidate: "):
            candidate = line.split(":", 1)[1].strip()
            if _VERSION.fullmatch(candidate):
                candidates[current] = candidate
    repositories = set()
    for line in _run("/usr/bin/apt-cache", "madison", *names).splitlines():
        parts = [part.strip() for part in line.split("|", 2)]
        if len(parts) == 3 and parts[0] in candidates and candidates[parts[0]] == parts[1] and parts[2]:
            repositories.add(parts[0])
    return AptSeries(series, installed, candidates, frozenset(repositories))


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


def package_plan(snapshot: AptSeries, selected: set[str]) -> tuple[str, ...]:
    """Run a single solver simulation for the requested additions and removals."""
    allowed = set(snapshot.modules)
    if not selected <= allowed:
        raise ValueError("Invalid PHP module selection")
    installed = allowed & snapshot.installed.keys()
    add, remove = selected - installed, installed - selected
    if add - snapshot.candidates.keys():
        raise ValueError("No cached candidate for: " + ", ".join(sorted(add - snapshot.candidates.keys())))
    if not add and not remove:
        return ()
    output = _run("/usr/bin/apt-get", "--simulate", "install",
                  *sorted(add), *(f"{name}-" for name in sorted(remove)))
    changes = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in ("Inst", "Remv", "Conf") and _PACKAGE.fullmatch(parts[1]):
            changes.append(f"{parts[0]} {parts[1]}")
    if not changes:
        raise ValueError("APT did not return a package transaction")
    if len(changes) > 160:
        raise ValueError("APT transaction too large for PHP review")
    return tuple(changes)
