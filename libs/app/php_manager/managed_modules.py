"""Private optional modules for one managed PHP series. The host's PHP configuration is never used."""

from dataclasses import asdict
import io
import json
from pathlib import Path
import re
import stat
import subprocess
import tarfile

from libs.JBLibs.managed_fs import ensure_managed_file
from libs.app.runtime_lock import touch_runtime_operation

from .extension_templates import EXTENSIONS
from .managed_install import (
    ManagedInstallError, ManagedInstallPlan, RuntimeProfile, _check_cli, _check_runtime_libraries,
    _MASKED_RUNTIME_ENV, _required_modules,
)
from .managed_inventory import _digest, _protected
from .module_packages import ModuleBundle, ModulePackage, verified_packages
from .module_probe import _modules, _php

_FOLDER = "sysapps-modules"
_NAMES = frozenset((*EXTENSIONS, "pdo_pgsql", "msgpack"))


def _api(plan: RuntimeProfile, runtime: Path) -> str:
    api = ""
    for binary in ("bin/php", "sbin/php-fpm"):
        info = _php(runtime / binary, "-n", "-i")
        match = re.search(r"(?m)^PHP Extension Build => API([0-9]{8}),NTS$", info)
        if (not match or (api and api != match[1])
                or f"Zend Extension Build => API4{match[1]},NTS" not in info.splitlines()
                or f"PHP Version => {plan.build.version}" not in info.splitlines()):
            raise ManagedInstallError("runtime_abi", binary)
        api = match[1]
    return api


def _unpack(deb: Path, row: ModulePackage, api: str, folder: Path) -> None:
    """Extract only the expected regular shared objects. No maintainer scripts, ini files or links."""
    if any(dep.startswith("phpapi-") and dep != f"phpapi-{api}" for dep in row.dependencies):
        raise ManagedInstallError("runtime_abi", row.name)
    result = subprocess.run(
        ["/usr/bin/dpkg-deb", "--fsys-tarfile", str(deb)], stdin=subprocess.DEVNULL,
        env=_MASKED_RUNTIME_ENV, capture_output=True, check=False, timeout=30,
    )
    if result.returncode:
        raise ManagedInstallError("module_download", row.name)
    with tarfile.open(fileobj=io.BytesIO(result.stdout), mode="r:") as archive:
        _extract(archive, row, f"usr/lib/php/{api}", folder)


def _extract(archive: tarfile.TarFile, row: ModulePackage, base: str, folder: Path) -> None:
    for name in row.modules:
        expected = f"{base}/{name}.so"
        matches = [item for item in archive if item.name.removeprefix("./") == expected]
        if (name not in _NAMES or len(matches) != 1 or not matches[0].isreg()
                or not 0 < matches[0].size <= 16 * 1024 * 1024):
            raise ManagedInstallError("runtime_abi", row.name)
        content = archive.extractfile(matches[0])
        if content is None:
            raise ManagedInstallError("module_download", row.name)
        with content:
            ensure_managed_file(folder / f"{name}.so", content.read(), mode=0o644, uid=0, gid=0)


def _settings(prefix: Path, names: tuple[str, ...], directory: str = _FOLDER) -> bytes:
    lines = ["", "; SysApps PHP modules"]
    for name in names:
        key = "zend_extension" if name == "xdebug" else "extension"
        lines.append(f'{key}="{prefix}/etc/{directory}/{name}.so"')
    return ("\n".join(lines) + "\n").encode("ascii")


def prepare_directory(plan: ManagedInstallPlan, bundle: ModuleBundle, runtime: Path, folder: Path) -> None:
    """Materialize only selected libraries into a new private directory and record exact hashes."""
    api = _api(plan, runtime)
    folder.mkdir()
    folder.chmod(0o755)
    if bundle.plan.source:
        records = tuple(verified_packages(plan, bundle))
        with tarfile.open(records[0][1], "r:gz") as archive:
            for row, _ in records:
                _extract(archive, row, "modules", folder)
    else:
        for row, deb in verified_packages(plan, bundle):
            _unpack(deb, row, api, folder)
            touch_runtime_operation()
    names = bundle.plan.modules
    manifest = {
        "api": api,
        "source": "php-pecl" if bundle.plan.source else "apt",
        "requested": bundle.plan.requested,
        "packages": [asdict(row) for row in bundle.plan.packages],
        "files": {name: _digest(folder / f"{name}.so") for name in names},
    }
    ensure_managed_file(folder / "manifest.json", (json.dumps(manifest, indent=2) + "\n").encode("ascii"),
                        mode=0o644, uid=0, gid=0)


_SET = rb"(?:base|sysapps-modules(?:-[a-f0-9]{64})?)"
_MARKER = re.compile(rb"(?m)^; SysApps selection (" + _SET + rb") (" + _SET + rb")$")


def selection(ini: bytes, config: Path) -> tuple[str, str | None]:
    """Decode only canonical directory names. An RC.7 install has an unversioned folder."""
    markers = _MARKER.findall(ini)
    if not markers and b"; SysApps selection " not in ini:
        return (_FOLDER if (config / _FOLDER).exists() else "base"), None
    if len(markers) != 1 or ini.count(b"; SysApps selection ") != 1:
        raise ManagedInstallError("module_changed")
    current, previous = markers[0]
    return current.decode("ascii"), previous.decode("ascii")


def stage_modules(plan: ManagedInstallPlan, runtime: Path) -> bytes:
    """Test the exact private libraries before reserving a slot. Return the final ini suffix."""
    bundle = plan.supplements
    if bundle is None:
        return b""
    folder = runtime / "etc" / _FOLDER
    prepare_directory(plan, bundle, runtime, folder)
    names = bundle.plan.modules
    config = (runtime / "etc/php.ini").read_bytes()
    if (relative := plan.build.opcache_module) is not None:
        config += f'\nzend_extension="{runtime / relative}"\n'.encode("ascii")
    ini = folder / "test.ini"
    ini.write_bytes(config + _settings(runtime, names))
    verify_modules(plan, runtime, runtime / "etc", ini)
    _check_cli(plan, runtime, ini)
    ini.unlink()
    return _settings(plan.build.prefix, names)


def active_module_files(config: Path, ini: Path) -> tuple[str, dict[str, str], dict[str, object]]:
    """Read the selected, hash-checked files without running PHP or loading inactive generations."""
    active, _ = selection(ini.read_bytes() if ini.exists() else b"", config)
    if active == "base":
        return "base", {}, {}
    folder = config / active
    manifest = folder / "manifest.json"
    if not _protected(manifest, stat.S_IFREG) or manifest.stat().st_size > 65536:
        raise ManagedInstallError("module_changed")
    if active != _FOLDER and active != f"{_FOLDER}-{_digest(manifest)}":
        raise ManagedInstallError("module_changed")
    data = json.loads(manifest.read_text(encoding="ascii"))
    if not isinstance(data, dict):
        raise ManagedInstallError("module_changed")
    files = data.get("files")
    if (not isinstance(files, dict) or not files or not set(files) <= _NAMES
            or not isinstance(data.get("requested"), list)):
        raise ManagedInstallError("module_changed")
    for name, digest in files.items():
        path = folder / f"{name}.so"
        if not _protected(path, stat.S_IFREG) or _digest(path) != digest:
            raise ManagedInstallError("module_changed", name)
    return active, files, data


def verify_modules(plan: RuntimeProfile, runtime: Path, config: Path, ini: Path) -> tuple[str, ...]:
    """A missing library, an incompatible update or one SAPI silently skipping a module is fatal."""
    active, files, data = active_module_files(config, ini)
    if active == "base":
        return ()
    folder = config / active
    requested = data["requested"]
    if (data.get("api") != _api(plan, runtime) or not isinstance(requested, list)
            or not set(requested) <= set(files) | set(plan.profile.extensions)):
        raise ManagedInstallError("module_changed")
    _check_runtime_libraries(folder, None, modules=tuple(files))
    args = ("-c", str(ini))
    for binary in (runtime / "bin/php", runtime / "sbin/php-fpm"):
        try:
            loaded = _modules(binary, args)
        except ManagedInstallError as error:
            raise ManagedInstallError("module_load", f"{binary.name} · {', '.join(files)}") from error
        missing = sorted((set(files) | {name.lower() for name in _required_modules(plan)}) - set(loaded))
        if missing:
            raise ManagedInstallError("module_load", f"{binary.name} · {', '.join(missing)}")
    checks = []
    if "imagick" in files:
        checks.append('$im=new Imagick(); $im->newImage(1,1,"white"); '
                      'if (!$im->getImageWidth() || !Imagick::getVersion()["versionString"]) exit(1);')
    if "xdebug" in files:
        checks.append('if (!in_array("Xdebug",get_loaded_extensions(true),true) || !phpversion("xdebug")) exit(2);')
    if checks:
        try:
            _php(runtime / "bin/php", *args, "-r", "".join(checks))
        except ManagedInstallError as error:
            raise ManagedInstallError("module_load", ", ".join(sorted(set(files) & {"imagick", "xdebug"}))) from error
    return tuple(files)
