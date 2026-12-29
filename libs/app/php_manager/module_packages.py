"""Resolve supplementary PHP modules from verified source builds or the host APT index without installing packages."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from libs.app.runtime_lock import touch_runtime_operation

from .apt_review import _repository_candidates, _run
from .extension_templates import EXTENSIONS
from .managed_install import ManagedInstallError, ManagedInstallPlan, _check_provenance, _MASKED_RUNTIME_ENV
from .managed_download import download_verified_asset
from .source_builds import module_release
from .managed_inventory import _digest, _protected


@dataclass(frozen=True)
class ModulePackage:
    name: str
    version: str
    sha256: str
    size: int
    modules: tuple[str, ...]
    dependencies: tuple[str, ...]

    @property
    def pin(self) -> str:
        return f"{self.name}={self.version}"


@dataclass(frozen=True)
class SourceKit:
    version: str
    ubuntu: str
    release_tag: str
    sha256: str
    size: int
    modules: tuple[str, ...]

    @property
    def filename(self) -> str:
        return f"php-{self.version}-ubuntu{self.ubuntu}-x86_64-modules.tar.gz"


@dataclass(frozen=True)
class ModulePlan:
    requested: tuple[str, ...]
    packages: tuple[ModulePackage, ...]
    missing: tuple[str, ...]
    source: SourceKit | None = None

    @property
    def modules(self) -> tuple[str, ...]:
        return tuple(module for row in self.packages for module in row.modules)


@dataclass(frozen=True)
class ModuleBundle:
    plan: ModulePlan
    directory: Path


def _index(names: tuple[str, ...]) -> dict[str, dict[str, str]]:
    versions, sources = _repository_candidates(names)
    if not sources:
        return {}
    # Do not mistake a dpkg status record or an older, still indexed build for a download.
    output = _run("/usr/bin/apt-cache", "show", "--no-all-versions", *sorted(sources), ok=(0, 100))
    result: dict[str, dict[str, str]] = {}
    for paragraph in output.split("\n\n"):
        row = dict(line.split(": ", 1) for line in paragraph.splitlines()
                   if not line.startswith(" ") and ": " in line)
        name = row.get("Package", "")
        if (name in sources and row.get("Version") == versions[name] and row.get("Architecture") == "amd64"
                and re.fullmatch(r"[a-f0-9]{64}", row.get("SHA256", ""))
                and row.get("Size", "").isdigit() and 0 < int(row["Size"]) <= 16 * 1024 * 1024):
            if name in result and row["SHA256"] != result[name]["SHA256"]:
                raise ManagedInstallError("module_changed", name)
            result[name] = row
    return result


def _source_kit(plan: ManagedInstallPlan) -> SourceKit | None:
    """The version and OS must both match. An old distro never borrows a newer distro's libraries."""
    item = module_release(plan.build.version)
    if item is not None:
        _check_provenance(item["release_tag"], item["run"], item["commit"])
        for entry in item["artifacts"]:
            if entry["ubuntu"] != plan.artifact.ubuntu:
                continue
            names = tuple(entry["modules"])
            if (not re.fullmatch(r"[a-f0-9]{64}", entry["sha256"]) or not 0 < entry["size"] < 64 * 1024 * 1024
                    or tuple(sorted(set(names))) != names or not set(names) <= {*EXTENSIONS, "pdo_pgsql"}):
                raise ManagedInstallError("module_changed")
            return SourceKit(plan.build.version, entry["ubuntu"], item["release_tag"], entry["sha256"],
                             entry["size"], names)
    return None


def _source_plan(kit: SourceKit, requested: tuple[str, ...], extra: list[str]) -> ModulePlan:
    versions = {row[0]: row[1] for row in (line.split("\t") for line in
                Path(__file__).with_name("module_sources.tsv").read_text(encoding="ascii").splitlines())}
    packages: list[ModulePackage] = []
    missing: list[str] = []
    for name in extra:
        modules = ("pgsql", "pdo_pgsql") if name == "pgsql" else (name,)
        if not set(modules) <= set(kit.modules):
            missing.append(name)
            continue
        packages.append(ModulePackage(name, versions.get(name, kit.version), kit.sha256, kit.size, modules, ()))
    return ModulePlan(requested, tuple(packages), tuple(missing), kit)


def resolve_modules(plan: ManagedInstallPlan, requested: tuple[str, ...], *,
                    from_source: bool | None = None) -> ModulePlan:
    """Resolve the PHP dependencies of payloads only. No PHP package or maintainer script runs."""
    if not set(requested) <= set(EXTENSIONS) or tuple(sorted(set(requested))) != requested:
        raise ManagedInstallError("module_changed")
    extra = sorted(set(requested) - set(plan.profile.extensions))
    if not extra:
        return ModulePlan(requested, (), ())
    if from_source is not False:
        kit = _source_kit(plan)
        if kit:
            source = _source_plan(kit, requested, extra)
            if not source.missing or from_source:
                return source
        elif from_source:
            raise ManagedInstallError("module_source")
    prefix = f"php{plan.build.series}-"
    # XSL's actual library is in -xml. PostgreSQL also supplies the PDO driver.
    aliases = {"xsl": "xml"}
    providers = {name: prefix + aliases.get(name, name) for name in (*extra, "igbinary", "msgpack")}
    try:
        index = _index(tuple(sorted(set(providers.values()))))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        raise ManagedInstallError("module_index") from error
    packages: dict[str, ModulePackage] = {}
    missing: set[str] = set()
    visiting: set[str] = set()

    def add(module: str) -> None:
        if module in packages or module in plan.profile.extensions:
            return
        if module in visiting:
            raise ManagedInstallError("module_changed", module)
        row = index.get(providers.get(module, ""))
        if row is None:
            missing.add(module)
            return
        visiting.add(module)
        depends = row.get("Depends", "") + ", " + row.get("Pre-Depends", "")
        names = re.findall(r"(?:^|,\s*)([a-z0-9.+-]+)", depends)
        for name in names:
            if name.startswith(prefix) and name != prefix + "common":
                add(name[len(prefix):])
        visiting.remove(module)
        packages[module] = ModulePackage(
            row["Package"], row["Version"], row["SHA256"], int(row["Size"]),
            ("pgsql", "pdo_pgsql") if module == "pgsql" else (module,),
            tuple(name for name in names if name.startswith(("lib", "zlib", "phpapi-"))),
        )

    for module in extra:
        add(module)
    return ModulePlan(requested, tuple(packages.values()), tuple(sorted(missing)))


@contextmanager
def download_modules(selection: ModulePlan) -> Iterator[ModuleBundle]:
    """Keep pinned archives private until the operator confirms or cancels."""
    if selection.missing or not selection.packages:
        raise ManagedInstallError("module_index", ", ".join(selection.missing))
    if selection.source:
        kit = selection.source
        with download_verified_asset(kit.release_tag, kit.filename, kit.size, kit.sha256, root=Path("/opt")) as path:
            yield ModuleBundle(selection, path.parent)
        return
    with tempfile.TemporaryDirectory(prefix=".phpsys-modules-", dir="/opt") as work:
        root = Path(work)
        result = subprocess.run(
            ["/usr/bin/apt-get", "-o", "APT::Get::AllowUnauthenticated=false",
             "-o", "Acquire::AllowInsecureRepositories=false", "-o", "Acquire::Retries=1",
             "download", *(row.pin for row in selection.packages)],
            cwd=root, env=_MASKED_RUNTIME_ENV, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=180, check=False,
        )
        if result.returncode:
            raise ManagedInstallError("module_download")
        for row in selection.packages:
            files = list(root.glob(row.name + "_*.deb"))
            if len(files) != 1 or not _protected(files[0], stat.S_IFREG):
                raise ManagedInstallError("module_download", row.name)
            files[0].rename(root / (row.name + ".deb"))
        touch_runtime_operation()
        yield ModuleBundle(selection, root)


def verified_packages(plan: ManagedInstallPlan, bundle: ModuleBundle) -> Iterator[tuple[ModulePackage, Path]]:
    """Bind preview and Apply to the same complete local plan, versions and bytes."""
    selection = bundle.plan
    if (selection.missing or not selection.packages or resolve_modules(
            plan, selection.requested, from_source=selection.source is not None) != selection
            or not _protected(bundle.directory, stat.S_IFDIR) or bundle.directory.stat().st_mode & 0o077):
        raise ManagedInstallError("module_changed")
    if selection.source:
        kit = selection.source
        archive = bundle.directory / kit.filename
        if (not _protected(archive, stat.S_IFREG) or archive.stat().st_size != kit.size
                or _digest(archive) != kit.sha256):
            raise ManagedInstallError("module_changed", kit.filename)
        for row in selection.packages:
            yield row, archive
        return
    for row in selection.packages:
        deb = bundle.directory / (row.name + ".deb")
        if not _protected(deb, stat.S_IFREG) or deb.stat().st_size != row.size or _digest(deb) != row.sha256:
            raise ManagedInstallError("module_changed", row.name)
        yield row, deb
