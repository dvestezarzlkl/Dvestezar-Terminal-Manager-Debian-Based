"""Inspect one dedicated PHP source with a private APT cache, never a global update."""

from dataclasses import dataclass
from enum import Enum
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from libs.JBLibs.managed_fs import (
    ManagedPathSnapshot, ensure_managed_directory, ensure_managed_file, restore_managed_path,
    snapshot_managed_path,
)

from .apt_runtime import ROOT
from .managed_health import WebProbe
from .managed_install import ManagedInstallError, _MASKED_RUNTIME_ENV
from .managed_inventory import _protected

_SOURCES = Path("/etc/apt/sources.list.d")
_HISTORY = ROOT / "sources"
_URL = re.compile(r"https?://(?:ppa\.launchpad(?:content)?\.net/ondrej/php/ubuntu|packages\.sury\.org/php)/?")
_SUITE = re.compile(r"[a-z][a-z0-9-]{0,40}")


class SourceState(Enum):
    AVAILABLE = "available"
    MISSING = "missing"
    UNKNOWN = "unknown"
    DISABLED = "disabled"


@dataclass(frozen=True)
class PhpSource:
    path: Path
    uri: str
    suite: str
    restore: bool


@dataclass(frozen=True)
class SourcePlan:
    source: PhpSource
    snapshot: ManagedPathSnapshot
    backup: ManagedPathSnapshot
    state: SourceState
    probe: WebProbe | None
    build: str


def _parse(path: Path, raw: bytes) -> tuple[str, str] | None:
    """One active PHP source per file. Never disable a mixed repository file."""
    text = raw.decode("utf-8")
    rows = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    if path.suffix == ".list":
        entries = [line.strip() for line in rows if line.strip()]
        found = [re.fullmatch(
            r"deb(?:-src)?\s+(?:\[(?:(?:arch=[a-z0-9,]+|signed-by=/[a-zA-Z0-9./_-]+)\s*)+\]\s+)?"
            r"(\S+)\s+(\S+)\s+main(?:\s+#.*)?", row,
        ) for row in entries]
        if (not any(row.startswith(("deb ", "deb\t")) for row in entries)
                or any(not item for item in found)):
            return None
        values = {item.groups() for item in found if item}
        if len(values) != 1:
            return None
        uri, suite = values.pop()
    elif path.suffix == ".sources":
        fields: dict[str, str] = {}
        last = ""
        for line in "\n".join(rows).strip("\n").splitlines():
            if line.startswith((" ", "\t")) and last == "signed-by":
                continue
            key, sep, value = line.partition(":")
            last = key.lower()
            if (not sep or last in fields or last not in {
                "types", "uris", "suites", "components", "signed-by", "architectures", "enabled",
            }):
                return None
            fields[last] = value.strip()
        if (fields.get("enabled", "yes").lower() != "yes"
                or fields.get("types") not in {"deb", "deb deb-src", "deb-src deb"}
                or fields.get("components") != "main"):
            return None
        uri, suite = fields.get("uris", ""), fields.get("suites", "")
    else:
        return None
    return (uri, suite) if _URL.fullmatch(uri) and _SUITE.fullmatch(suite) else None


def _disabled(path: Path, data: bytes) -> bytes:
    if path.suffix == ".list":
        return b"".join(b"# " + line for line in data.splitlines(keepends=True))
    pattern = rb"(?im)^enabled:[ \t]*yes[ \t]*\r?$"
    if re.search(pattern, data):
        return re.sub(pattern, b"Enabled: no", data)
    return b"Enabled: no\n" + data


def _backup(path: Path) -> ManagedPathSnapshot:
    copy = _HISTORY / path.name
    if not os.path.lexists(_HISTORY):
        return ManagedPathSnapshot(copy, "missing")
    if not _protected(_HISTORY, stat.S_IFDIR):
        raise ManagedInstallError("unsafe_directory")
    return snapshot_managed_path(copy)


def _identify(path: Path) -> tuple[PhpSource, ManagedPathSnapshot, ManagedPathSnapshot]:
    if (path.parent != _SOURCES or not re.fullmatch(r"[a-zA-Z0-9_.-]+\.(list|sources)", path.name)
            or not _protected(path, stat.S_IFREG)):
        raise ManagedInstallError("source_changed")
    original, backup = snapshot_managed_path(path), _backup(path)
    undo = backup.kind != "missing"
    raw = backup.data if undo else original.data
    parsed = _parse(path, raw)
    if (not parsed or (undo and (backup.kind != "file" or backup.uid != 0 or backup.mode != 0o600
                                 or original.data != _disabled(path, raw)))):
        raise ManagedInstallError("source_changed")
    return PhpSource(path, *parsed, undo), original, backup


def php_sources() -> tuple[PhpSource, ...]:
    """Only offer allowlisted, unambiguous definitions and our exact disabled copies."""
    from libs.JBLibs.managed_fs import ManagedFsError

    result = []
    for path in sorted(_SOURCES.glob("*")):
        try:
            result.append(_identify(path)[0])
        except (OSError, UnicodeError, ManagedFsError, ManagedInstallError):
            continue
    return tuple(result)


def _classify(source: PhpSource, code: int, output: str) -> SourceState:
    if code == 0 and not re.search(r"(?m)^(?:E:|Err:|W: Failed)", output):
        return SourceState.AVAILABLE
    # DNS, transport, signature errors and a missing optional index are inconclusive.
    missing = f"'{source.uri.rstrip('/')} {source.suite} Release'"
    if (code == 100 and re.search(r"(?m)^\s+404\s", output)
            and any(line.startswith("E: The repository ") and missing in line
                    and ("does not have a Release file" in line or "no longer has a Release file" in line)
                    for line in output.splitlines())):
        return SourceState.MISSING
    return SourceState.UNKNOWN


def _check(source: PhpSource, raw: bytes) -> SourceState:
    with tempfile.TemporaryDirectory(prefix="sysapps-apt-") as work:
        root = Path(work)
        for directory in ("parts", "lists", "cache"):
            (root / directory).mkdir()
        settings = root / "apt.conf"
        settings.write_text(f'Dir::Etc::parts "{root}/parts";\nDir::Etc::main "/dev/null";\n')
        single = root / source.path.name
        single.write_bytes(raw)
        try:
            result = subprocess.run(
                ["/usr/bin/apt-get", "-o", f"Dir::Etc::sourcelist={single}", "-o", "Dir::Etc::sourceparts=-",
                 "-o", f"Dir::State::lists={root}/lists/", "-o", f"Dir::Cache={root}/cache/",
                 "-o", "Acquire::Retries=0", "-o", "Acquire::Languages=none", "-o", "Acquire::http::Timeout=10",
                 "-o", "Acquire::AllowInsecureRepositories=false", "-o", "APT::Update::Error-Mode=any", "update"],
                env={**_MASKED_RUNTIME_ENV, "APT_CONFIG": str(settings)}, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace", timeout=45, check=False,
            )
        except subprocess.TimeoutExpired:
            return SourceState.UNKNOWN
        return _classify(source, result.returncode, result.stdout)


def review_source(source: PhpSource, probe: WebProbe | None) -> SourcePlan:
    from .apt_retirement import verify_destination

    fresh, saved, backup = _identify(source.path)
    if fresh != source:
        raise ManagedInstallError("source_changed")
    build = "" if source.restore else verify_destination(probe)
    state = SourceState.DISABLED if source.restore else _check(source, saved.data)
    return SourcePlan(source, saved, backup, state, probe, build)


def apply_source(plan: SourcePlan) -> None:
    """Recheck the URL and configuration. The operator confirms this action separately."""
    from .apt_transition import retirement_lock

    with retirement_lock():
        if (plan.state not in (SourceState.DISABLED, SourceState.MISSING)
                or review_source(plan.source, plan.probe) != plan
                or snapshot_managed_path(plan.source.path) != plan.snapshot):
            raise ManagedInstallError("source_changed")
        original, backup = plan.snapshot, plan.backup
        if not plan.source.restore:
            if not _HISTORY.exists():
                ensure_managed_directory(_HISTORY, mode=0o700, uid=0, gid=0)
            ensure_managed_file(backup.path, original.data, mode=0o600, uid=0, gid=0)
        data = backup.data if plan.source.restore else _disabled(original.path, original.data)
        try:
            ensure_managed_file(original.path, data, mode=original.mode, uid=original.uid, gid=original.gid)
            if snapshot_managed_path(original.path).data != data:
                raise ManagedInstallError("source_changed")
            if plan.source.restore:
                restore_managed_path(ManagedPathSnapshot(backup.path, "missing"))
        except (Exception, KeyboardInterrupt):
            restore_managed_path(original)
            restore_managed_path(backup)
            raise


def has_source_backup() -> bool:
    return _HISTORY.is_dir() and any(source.restore for source in php_sources())
