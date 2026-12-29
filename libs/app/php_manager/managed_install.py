"""Install a parallel managed PHP CLI/FPM pair from an exact CI artifact."""

from contextlib import contextmanager
from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import socket
import stat
import subprocess
import tarfile
import tempfile
from typing import TYPE_CHECKING, BinaryIO, Iterator, Protocol
import zipfile

from libs.JBLibs.helper import haveSystemd
from libs.JBLibs.managed_fs import (
    ensure_managed_directory, ensure_managed_file, restore_managed_path,
    snapshot_managed_path,
)
from libs.JBLibs.systemdService import c_service
from libs.app.runtime_lock import touch_runtime_operation

from .catalog import PlatformMismatchError, detect_platform
from .fpm_service import _execution_config, validate_fpm_config
from .managed_inventory import ManagedPhp, _digest, _protected, managed_php, read_managed_builds
from .source_builds import SourceBuildProfile, source_build_profiles


if TYPE_CHECKING:
    from .module_packages import ModuleBundle


# The migrated APT 8.2 workflow retains its established module ABI.
_OPCACHE = managed_php("8.2.37").opcache_module
assert _OPCACHE is not None
_MASKED_RUNTIME_ENV = {"PATH": os.defpath, "LC_ALL": "C"}


class ManagedInstallError(RuntimeError):
    """Stable error code and optional safe detail, translated at the menu boundary."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code)
        self.detail = detail


@dataclass(frozen=True)
class ManagedArtifact:
    ubuntu: str
    artifact_id: int
    size: int
    sha256: str
    zip_size: int
    zip_sha256: str
    cli_sha256: str
    release_tag: str | None = None
    workflow_run: int | None = None
    source_commit: str | None = None

    @property
    def target(self) -> str:
        return f"Ubuntu {self.ubuntu} x86_64"


@dataclass(frozen=True)
class PublishedBuild:
    profile: SourceBuildProfile
    release_tag: str
    run: int
    commit: str
    artifacts: dict[str, ManagedArtifact]


def _check_provenance(tag: object, run: object, commit: object) -> None:
    if (not isinstance(tag, str) or not re.fullmatch(r"sys-apps-v[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[1-9][0-9]*)?", tag)
            or type(run) is not int or run < 1 or not isinstance(commit, str) or not re.fullmatch(r"[a-f0-9]{40}", commit)):
        raise ValueError("Invalid managed PHP release")


def _load_published_builds() -> dict[str, PublishedBuild]:
    """Read immutable asset pins from the same catalog used by download and selection."""
    raw = json.loads(Path(__file__).with_name("published_builds.json").read_text(encoding="ascii"))
    if raw["format"] != 1:
        raise ValueError("Invalid managed PHP release catalog")
    profiles = {profile.version: profile for profile in source_build_profiles(include_previous=True)}
    releases: dict[str, PublishedBuild] = {}
    for entry in raw["builds"]:
        profile = profiles[entry["version"]]
        tag, run, commit = entry["release_tag"], entry["run"], entry["commit"]
        if profile.series in releases:
            raise ValueError("Duplicate managed PHP series")
        _check_provenance(tag, run, commit)
        artifacts: dict[str, ManagedArtifact] = {}
        for pins in entry["artifacts"]:
            artifact = ManagedArtifact(**pins)
            if any(key in pins for key in ("release_tag", "workflow_run", "source_commit")):
                _check_provenance(artifact.release_tag, artifact.workflow_run, artifact.source_commit)
            if (artifact.ubuntu in artifacts or artifact.target not in profile.targets
                    or any(type(value) is not int or value < 1
                           for value in (artifact.artifact_id, artifact.size, artifact.zip_size))
                    or not all(re.fullmatch(r"[a-f0-9]{64}", digest)
                               for digest in (artifact.sha256, artifact.zip_sha256, artifact.cli_sha256))):
                raise ValueError("Invalid managed PHP artifact pins")
            artifacts[artifact.ubuntu] = artifact
        if not artifacts:
            raise ValueError("Managed PHP release has no compatible artifact")
        releases[profile.series] = PublishedBuild(profile, tag, run, commit, artifacts)
    return releases


_PUBLISHED_BUILDS = _load_published_builds()
MANAGED_SERIES = tuple(sorted(_PUBLISHED_BUILDS, key=lambda version: tuple(map(int, version.split(".")))))


class RuntimeProfile(Protocol):
    """Health checks need the exact runtime being checked, independent of the download."""

    @property
    def build(self) -> ManagedPhp: ...

    @property
    def profile(self) -> SourceBuildProfile: ...


@dataclass(frozen=True)
class ManagedInstallPlan:
    build: ManagedPhp
    artifact: ManagedArtifact
    profile: SourceBuildProfile
    workflow_run: int
    source_commit: str
    release_tag: str
    supplements: "ModuleBundle | None" = None

    @property
    def base(self) -> "ManagedInstallPlan":
        return replace(self, supplements=None)


def _check_destination(build: ManagedPhp) -> None:
    service = c_service(build.unit)
    reserved = (build.prefix, build.receipt, build.unit_file, build.socket.parent)
    if any(os.path.lexists(path) for path in reserved) or service.unit_file or service.unit:
        raise ManagedInstallError("occupied")
    for directory in (build.prefix.parent, build.receipt.parent, build.unit_file.parent):
        existing = directory if os.path.lexists(directory) else directory.parent
        if not _protected(existing, stat.S_IFDIR):
            raise ManagedInstallError("unsafe_directory")


def compatible_managed(host: dict[str, str], series: str) -> ManagedInstallPlan:
    """Resolve a published build for the detected host and explicitly selected series."""
    release = _PUBLISHED_BUILDS.get(series)
    artifact = release.artifacts.get(host["version_id"]) if release else None
    if host["os_id"] != "ubuntu" or host["arch"] != "x86_64" or release is None or artifact is None:
        raise ManagedInstallError("platform")
    build = managed_php(release.profile.version)
    return ManagedInstallPlan(build, artifact, release.profile, artifact.workflow_run or release.run,
                              artifact.source_commit or release.commit, artifact.release_tag or release.release_tag)


def compatible_php82(host: dict[str, str]) -> ManagedInstallPlan:
    return compatible_managed(host, "8.2")


def target_managed(series: str) -> ManagedInstallPlan:
    """Detect the compatible artifact while checking the actual systemd host."""
    if os.name != "posix" or os.geteuid() != 0:
        raise ManagedInstallError("root_required")
    if not haveSystemd():
        raise ManagedInstallError("systemd_required")
    try:
        host = detect_platform()
    except PlatformMismatchError as exc:
        raise ManagedInstallError("platform") from exc
    return compatible_managed(host, series)


def target_php82() -> ManagedInstallPlan:
    return target_managed("8.2")


def plan_managed_php(series: str) -> ManagedInstallPlan:
    """Select the pinned artifact and check that the independent slot is free."""
    plan = target_managed(series)
    _check_destination(plan.build)
    return plan


def plan_managed_php82() -> ManagedInstallPlan:
    return plan_managed_php("8.2")


@contextmanager
def _open_artifact(path: Path) -> Iterator[BinaryIO]:
    # The path is operator-supplied. Refuse special files even if replaced during the open.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ManagedInstallError("artifact_file")
        yield stream


def _copy_verified(
    source: BinaryIO, size: int, sha256: str, staged: BinaryIO | None,
) -> None:
    digest = hashlib.sha256()
    copied = 0
    for block in iter(lambda: source.read(1024 * 1024), b""):
        copied += len(block)
        if copied > size:
            raise ManagedInstallError("artifact_digest")
        digest.update(block)
        if staged is not None:
            staged.write(block)
    if copied != size or digest.hexdigest() != sha256:
        raise ManagedInstallError("artifact_digest")


def verify_managed_artifact(
    plan: ManagedInstallPlan, path: Path, staged: BinaryIO | None = None,
) -> None:
    """Only parse an authenticated copy. Both inputs produce the same checked tar.gz."""
    if not path.is_absolute():
        raise ManagedInstallError("artifact_file")
    artifact = plan.artifact
    try:
        with _open_artifact(path) as source:
            size = os.fstat(source.fileno()).st_size
            if size == artifact.size:
                _copy_verified(source, artifact.size, artifact.sha256, staged)
                return
            if size != artifact.zip_size:
                raise ManagedInstallError("artifact_digest")
            with tempfile.TemporaryFile() as checked:
                _copy_verified(source, artifact.zip_size, artifact.zip_sha256, checked)
                checked.seek(0)
                with zipfile.ZipFile(checked) as archive:
                    files = archive.infolist()
                    filename = f"php-{plan.build.version}-cli-fpm.tar.gz"
                    if (len(files) != 1 or files[0].file_size != artifact.size
                            or PurePosixPath(files[0].filename).name != filename):
                        raise ManagedInstallError("artifact_layout")
                    # Stream the member, never extract the ZIP's generated directory.
                    with archive.open(files[0]) as payload:
                        _copy_verified(payload, artifact.size, artifact.sha256, staged)
    except zipfile.BadZipFile as exc:
        raise ManagedInstallError("artifact_layout") from exc
    except OSError as exc:
        raise ManagedInstallError("artifact_file") from exc


def _unpack_php(archive: BinaryIO, destination: Path, build_prefix: PurePosixPath) -> None:
    """Extract the PHP recipe's fixed prefix and its one internal phar link."""
    archive.seek(0)
    phar = PurePosixPath("bin/phar")
    paths: set[PurePosixPath] = set()
    with tarfile.open(fileobj=archive, mode="r:gz") as source:
        for member in source:
            name = PurePosixPath(member.name)
            if not name.is_relative_to(build_prefix) or ".." in name.parts:
                raise ManagedInstallError("artifact_layout")
            relative = name.relative_to(build_prefix)
            if relative in paths or (relative != phar and relative.is_relative_to(phar)):
                raise ManagedInstallError("artifact_layout")
            paths.add(relative)
            target = destination.joinpath(*relative.parts)
            if member.isdir():
                target.mkdir(mode=0o755, parents=True, exist_ok=True)
                target.chmod(0o755)
            elif not relative.parts:
                raise ManagedInstallError("artifact_layout")
            elif member.issym() and relative == phar and member.linkname == "phar.phar":
                target.symlink_to(member.linkname)
            elif member.isreg():
                contents = source.extractfile(member)
                if contents is None:
                    raise ManagedInstallError("artifact_layout")
                with contents, target.open("xb") as output:
                    shutil.copyfileobj(contents, output, length=1024 * 1024)
                target.chmod(0o755 if member.mode & 0o111 else 0o644)
            else:
                raise ManagedInstallError("artifact_layout")


def _write_php_configuration(plan: ManagedInstallPlan, extra_ini: bytes = b"") -> None:
    build = plan.build
    ini = build.prefix / "etc/php.ini"
    php_ini = ini.read_bytes()
    if (relative := build.opcache_module) is not None:
        opcache = build.prefix / relative
        if not opcache.is_file():
            raise ManagedInstallError("artifact_layout")
        php_ini += f'\nzend_extension="{opcache}"\n'.encode("ascii")
    fpm_conf = (
        f"[global]\nerror_log = syslog\nsyslog.ident = {build.unit_file.stem}\ndaemonize = no\n"
        f"include = {build.prefix}/etc/php-fpm.d/*.conf\n"
    )
    pool = (
        "[www]\nuser = www-data\ngroup = www-data\n"
        f"listen = {build.socket}\n"
        "listen.owner = www-data\nlisten.group = www-data\nlisten.mode = 0660\n"
        "pm = ondemand\npm.max_children = 4\n"
    )
    for path, data in (
        (ini, php_ini + extra_ini),
        (build.prefix / "etc/php-fpm.conf", fpm_conf.encode("ascii")),
        (build.prefix / "etc/php-fpm.d/www.conf", pool.encode("ascii")),
    ):
        ensure_managed_file(path, data, mode=0o644, uid=0, gid=0)


def _check_runtime_libraries(prefix: Path, opcache: Path | None = _OPCACHE, *,
                             modules: tuple[str, ...] = ()) -> None:
    # Only inspect staged binaries after verifying the exact upstream archive.
    missing: set[str] = set()
    paths = tuple(Path(f"{name}.so") for name in modules) if modules else (Path("bin/php"), Path("sbin/php-fpm"))
    for relative in paths if opcache is None else (*paths, opcache):
        binary = prefix / relative
        if not binary.is_file():
            raise ManagedInstallError("artifact_layout")
        result = subprocess.run(
            ["ldd", str(binary)], env=_MASKED_RUNTIME_ENV, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=10, check=False,
        )
        missing.update(name.decode("ascii") for name in re.findall(
            rb"(?m)^[ \t]*([A-Za-z0-9_.+-]{1,80}) => not found[ \t]*$", result.stdout,
        ))
        if result.returncode and not missing:
            raise ManagedInstallError("runtime_abi")
    if missing:
        raise ManagedInstallError("runtime_libraries", ", ".join(sorted(missing)))


def _required_modules(plan: RuntimeProfile, *, configured: bool = True) -> tuple[str, ...]:
    return module_names(plan.profile.extensions, configured=configured or plan.build.opcache_module is None)


def module_names(extensions: tuple[str, ...], *, configured: bool = True) -> tuple[str, ...]:
    # mysql's display entry represents the compiled mysqlnd/mysqli/PDO feature set.
    modules = {
        "mysql": ("mysqli", "pdo_mysql", "mysqlnd"),
        "opcache": ("Zend OPcache",) if configured else (),
        "pgsql": ("pgsql", "pdo_pgsql"),
        "xml": ("dom", "xml", "xmlreader", "xmlwriter"),
    }
    return tuple(module for name in extensions for module in modules.get(name, (name,)))


def _check_cli(plan: RuntimeProfile, prefix: Path, ini: Path | None = None) -> None:
    expected = _required_modules(plan, configured=ini is not None)
    probe = (
        'if (PHP_SAPI !== "cli" || PHP_VERSION !== $argv[1] || phpversion("apcu") !== $argv[2]) exit(1);'
        'foreach (array_slice($argv, 3) as $module) if (!extension_loaded($module)) exit(2);'
        'exit(apcu_store("sysapps-install-probe", 42) && apcu_fetch("sysapps-install-probe") === 42 ? 0 : 3);'
    )
    config_args = ("-c", str(ini)) if ini is not None else ("-n",)
    result = subprocess.run(
        [str(prefix / "bin/php"), *config_args, "-d", "apc.enable_cli=1", "-r", probe, "--",
         plan.build.version, plan.profile.apcu_version, *expected],
        env=_MASKED_RUNTIME_ENV, stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=False,
    )
    if result.returncode or result.stderr:
        raise ManagedInstallError("cli_check")


def _unit_content(build: ManagedPhp) -> bytes:
    return (
        f"[Unit]\nDescription=SysApps PHP {build.series} FPM\nAfter=network.target\n\n"
        "[Service]\nType=notify\n"
        f"ExecStart={build.prefix}/sbin/php-fpm --nodaemonize "
        f"--fpm-config {build.prefix}/etc/php-fpm.conf -c {build.prefix}/etc/php.ini\n"
        "ExecReload=/bin/kill -USR2 $MAINPID\nKillSignal=SIGQUIT\n"
        f"RuntimeDirectory={build.socket.parent.name}\nRuntimeDirectoryMode=0755\n"
        "TimeoutStartSec=20s\nTimeoutStopSec=20s\nRestart=on-failure\n\n"
        "[Install]\nWantedBy=multi-user.target\n"
    ).encode("ascii")


def _activate(build: ManagedPhp, service: c_service) -> None:
    status = service.status()
    binary, ini, config = (build.prefix / relative for relative in (
        "sbin/php-fpm", "etc/php.ini", "etc/php-fpm.conf",
    ))
    if (status is None or status.Id != build.unit or status.LoadState != "loaded"
            or status.FragmentPath != str(build.unit_file)
            or _execution_config(status, binary, config, ini) != (True, ini)
            or not service.start()):
        raise ManagedInstallError("service_start")
    try:
        if not stat.S_ISSOCK(build.socket.lstat().st_mode):
            raise ManagedInstallError("socket_check")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(3)
            connection.connect(str(build.socket))
    except OSError as exc:
        raise ManagedInstallError("socket_check") from exc
    if not service.enable():
        raise ManagedInstallError("service_enable")
    if not service.running():
        raise ManagedInstallError("service_start")


def _receipt(plan: ManagedInstallPlan, runtime: Path | None = None) -> bytes:
    build = plan.build
    runtime = runtime or build.prefix
    return (json.dumps({
        "schema": "phpsys-installed/v1",
        "version": build.version,
        "cli_sha256": _digest(runtime / "bin/php"),
        "fpm_sha256": _digest(runtime / "sbin/php-fpm"),
        "artifact_sha256": plan.artifact.sha256,
        "artifact_id": plan.artifact.artifact_id,
        "workflow_run": plan.workflow_run,
        "source_commit": plan.source_commit,
        "target": plan.artifact.target,
    }, indent=2) + "\n").encode("ascii")


@contextmanager
def _staged_php(plan: ManagedInstallPlan, path: Path) -> Iterator[Path]:
    """Use the same private staging area and runtime checks for preview and Apply."""
    build = plan.build
    with tempfile.TemporaryDirectory(prefix=".phpsys-stage-", dir=build.prefix.parent.parent) as work:
        candidate = Path(work) / build.prefix.name
        with tempfile.TemporaryFile(dir=work) as checked:
            verify_managed_artifact(plan, path, checked)
            build_prefix = PurePosixPath(build.prefix.as_posix().lstrip("/"))
            _unpack_php(checked, candidate, build_prefix)
        if _digest(candidate / "bin/php") != plan.artifact.cli_sha256:
            raise ManagedInstallError("artifact_digest")
        _check_runtime_libraries(candidate, build.opcache_module)
        yield candidate


def review_managed_artifact(plan: ManagedInstallPlan, path: Path) -> None:
    """Check the target runtime before prompting, leaving no installed files."""
    from .managed_modules import stage_modules

    with _staged_php(plan, path) as candidate:
        _check_cli(plan, candidate)
        stage_modules(plan, candidate)


@contextmanager
def managed_slot_lock(build: ManagedPhp) -> Iterator[None]:
    """Serialize changes to the managed slot registry with existing filesystem ownership."""
    import fcntl

    fd = os.open(build.receipt.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ManagedInstallError("runtime_busy") from error
        yield
    finally:
        os.close(fd)


def install_managed_php(plan: ManagedInstallPlan, path: Path) -> ManagedPhp:
    """Revalidate the plan and archive, then install and verify an independent runtime."""
    from .managed_jailkit import sync_slot
    from .managed_modules import stage_modules, verify_modules

    if plan_managed_php(plan.build.series) != plan.base:
        raise ManagedInstallError("plan_changed")
    build = plan.build
    for directory in (build.prefix.parent, build.receipt.parent):
        if not os.path.lexists(directory):
            ensure_managed_directory(directory, mode=0o755, uid=0, gid=0)
    with managed_slot_lock(build), _staged_php(plan, path) as candidate:
        if plan_managed_php(build.series) != plan.base:
            raise ManagedInstallError("plan_changed")
        _check_cli(plan, candidate)
        extra_ini = stage_modules(plan, candidate)
        touch_runtime_operation()
        unit_before = snapshot_managed_path(build.unit_file)
        receipt_before = snapshot_managed_path(build.receipt)
        if unit_before.kind != "missing" or receipt_before.kind != "missing":
            raise ManagedInstallError("occupied")
        # Reserve the prefix atomically. A concurrent first install cannot replace it.
        build.prefix.mkdir(mode=0o700)
        service: c_service | None = None
        unit_written = False
        receipt_written = False
        try:
            candidate.replace(build.prefix)
            _write_php_configuration(plan, extra_ini)
            ini = build.prefix / "etc/php.ini"
            if plan.supplements and verify_modules(plan, build.prefix, ini.parent, ini) != plan.supplements.plan.modules:
                raise ManagedInstallError("module_changed")
            _check_cli(plan, build.prefix, ini)
            if not validate_fpm_config(build.prefix / "sbin/php-fpm", build.prefix / "etc/php-fpm.conf", ini):
                raise ManagedInstallError("fpm_check")
            touch_runtime_operation()
            unit_written = True
            ensure_managed_file(build.unit_file, _unit_content(build), mode=0o644, uid=0, gid=0)
            service = c_service(build.unit)
            service.systemdRestart()
            _activate(build, service)
            touch_runtime_operation()
            receipt_written = True
            ensure_managed_file(build.receipt, _receipt(plan), mode=0o600, uid=0, gid=0)
            if build not in read_managed_builds():
                raise ManagedInstallError("receipt_check")
            sync_slot(build)
        except (Exception, KeyboardInterrupt):
            try:
                if service is not None:
                    service.stop()
                    service.disable()
                    status = service.status()
                    if (status is None or status.ActiveState not in ("inactive", "failed")
                            or status.MainPID or service.enabled(status)):
                        raise ManagedInstallError("rollback_incomplete")
                    if status.ActiveState == "failed":
                        service.resetFailed()
                if receipt_written:
                    restore_managed_path(receipt_before)
                if unit_written:
                    restore_managed_path(unit_before)
                    c_service(build.unit).systemdRestart()
                shutil.rmtree(build.prefix)
            except (Exception, KeyboardInterrupt) as cleanup:
                raise ManagedInstallError("rollback_incomplete") from cleanup
            raise
    return build
