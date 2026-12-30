"""Checks for a staged PHP runtime and for the selected local FPM service."""

from dataclasses import dataclass
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time

from libs.JBLibs.systemdService import c_service, c_service_status

from .fpm_service import validate_fpm_config
from .managed_modules import verify_modules
from .managed_install import (
    ManagedInstallError, RuntimeProfile, _check_cli, _MASKED_RUNTIME_ENV,
)


@dataclass(frozen=True)
class WebProbe:
    host: str
    path: str

    @classmethod
    def parse(cls, value: str) -> "WebProbe | None":
        """The destination is always loopback. Never follow redirects or send credentials."""
        if not value:
            return None
        host, separator, path = value.partition("/")
        if (not separator or len(host) > 253 or not all(
                re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                for part in host.split("."))
                or not re.fullmatch(r"[a-zA-Z0-9_./-]{1,240}\.php", path)
                or any(segment in ("", ".", "..") for segment in path.split("/"))):
            raise ManagedInstallError("probe_input")
        return cls(host.lower(), "/" + path)

    def verify(self, plan: RuntimeProfile, master: int) -> None:
        self.verify_runtime(plan.build.version, master, plan.profile.apcu_version)

    def verify_runtime(self, version: str, master: int, apcu: str | None,
                       modules: tuple[str, ...] = (), *, worker_uid: int | None = None) -> None:
        """Check the responding worker, optionally including the complete extension set."""
        client = http.client.HTTPConnection("127.0.0.1", 80, timeout=5)
        try:
            client.request("GET", self.path, headers={"Host": self.host, "Cache-Control": "no-store"})
            reply = client.getresponse()
            if reply.status != 200:
                raise ManagedInstallError("web_probe", f"HTTP {reply.status}")
            data = json.loads(reply.read(8193))
            if (not isinstance(data, dict) or data.get("version") != version
                    or data.get("sapi") != "fpm-fcgi" or type(data.get("pid")) is not int
                    or (apcu is not None and (data.get("apcu") != apcu or data.get("cache") is not True))
                    or (modules and (not isinstance(data.get("modules"), list)
                                     or not all(isinstance(name, str) for name in data["modules"])
                                     or set(modules) != {name.lower() for name in data["modules"]}))
                    or data["pid"] <= 1):
                raise ManagedInstallError("web_probe")
            # Site must actually use a child of this master, even for equal PHP versions.
            status = Path(f"/proc/{data['pid']}/status").read_text(encoding="ascii", errors="replace")
            if (not re.search(rf"(?m)^PPid:\s*{master}$", status)
                    or (worker_uid is not None and not re.search(rf"(?m)^Uid:\s*{worker_uid}\s", status))):
                raise ManagedInstallError("web_probe")
        except (OSError, ValueError, http.client.HTTPException) as exc:
            raise ManagedInstallError("web_probe") from exc
        finally:
            client.close()


def _wait_socket(path: Path) -> None:
    deadline = time.monotonic() + 6
    while True:
        try:
            with socket.socket(socket.AF_UNIX) as connection:
                connection.settimeout(1)
                connection.connect(str(path))
            return
        except OSError as exc:
            if time.monotonic() >= deadline:
                raise ManagedInstallError("socket_check") from exc
            time.sleep(0.1)


def _check_fpm_version(plan: RuntimeProfile, binary: Path) -> None:
    """A valid configuration or a matching CLI alone cannot identify the FPM patch."""
    result = subprocess.run(
        [str(binary), "-n", "-v"], env=_MASKED_RUNTIME_ENV, stdin=subprocess.DEVNULL,
        capture_output=True, timeout=10, check=False,
    )
    expected = f"PHP {plan.build.version} (fpm-fcgi)".encode("ascii")
    if result.returncode or not result.stdout.startswith(expected):
        raise ManagedInstallError("fpm_version")


def check_candidate(plan: RuntimeProfile, runtime: Path, *, ini_bytes: bytes | None = None,
                    module_root: Path | None = None) -> None:
    """Check the real pool config, then start a disposable FPM with a private listener."""
    config = plan.build.prefix / "etc"
    binary = runtime / "sbin/php-fpm"
    _check_fpm_version(plan, binary)
    with tempfile.TemporaryDirectory(prefix="phpsys-check-", dir="/run") as tmp:
        root = Path(tmp)
        ini = root / "php.ini"
        # Test OPcache even when the administrator has disabled it in the active ini.
        raw = (config / "php.ini").read_bytes() if ini_bytes is None else ini_bytes
        if (opcache := plan.build.opcache_module) is not None:
            raw = raw.replace(os.fsencode(plan.build.prefix / opcache), os.fsencode(runtime / opcache))
            if not re.search(rb"(?im)^\s*zend_extension\s*=[^\n;]*opcache", raw):
                raw += b'\nzend_extension="' + os.fsencode(runtime / opcache) + b'"\n'
        ini.write_bytes(raw)
        verify_modules(plan, runtime, module_root or config, ini)
        _check_cli(plan, runtime, ini)
        if not validate_fpm_config(binary, config / "php-fpm.conf", ini):
            raise ManagedInstallError("fpm_check")
        smoke_pool(binary, ini, root)


def smoke_pool(binary: Path, ini: Path, root: Path) -> None:
    """Start only a disposable pool with a private socket, then ping it if possible."""
    sock = root / "test.sock"
    conf = root / "php-fpm.conf"
    conf.write_text(
        f"[global]\nerror_log={root}/log\n[probe]\nlisten={sock}\n"
        "user=www-data\ngroup=www-data\npm=ondemand\npm.max_children=1\nping.path=/ping\n",
        encoding="ascii",
    )
    with subprocess.Popen(
        [str(binary), "-F", "-c", str(ini), "-y", str(conf)], env=_MASKED_RUNTIME_ENV,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ) as process:
        try:
            _wait_socket(sock)
            client = shutil.which("cgi-fcgi", path=os.defpath)
            if client:
                result = subprocess.run(
                    [client, "-bind", "-connect", str(sock)], timeout=5,
                    env={**_MASKED_RUNTIME_ENV, "REQUEST_METHOD": "GET", "SCRIPT_NAME": "/ping",
                         "SCRIPT_FILENAME": "/ping", "REQUEST_URI": "/ping"},
                    capture_output=True, stdin=subprocess.DEVNULL, check=False,
                )
                if result.returncode or not result.stdout.rstrip().endswith(b"pong"):
                    raise ManagedInstallError("socket_check")
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def running_master(binary: Path, service: c_service, enabled: bool | None = None,
                   *, status: c_service_status | None = None) -> int:
    """Check the active service and the actual executable before trusting a worker PID."""
    if status is None:
        status = service.status()
    if (status is None or not service.running(status) or status.MainPID <= 1
            or (enabled is not None and service.enabled(status) != enabled)
            or not binary.samefile(f"/proc/{status.MainPID}/exe")):
        raise ManagedInstallError("service_start")
    return status.MainPID


def check_running(plan: RuntimeProfile, service: c_service, enabled: bool,
                  sockets: tuple[str, ...], probe: WebProbe | None) -> int:
    """Check identity, boot policy, runtime sockets and, when selected, HTTP via the vhost."""
    build = plan.build
    master = running_master(build.prefix / "sbin/php-fpm", service, enabled)
    verify_modules(plan, build.prefix, build.prefix / "etc", build.prefix / "etc/php.ini")
    _check_cli(plan, build.prefix)
    _check_fpm_version(plan, build.prefix / "sbin/php-fpm")
    for path in sockets:
        _wait_socket(Path(path))
    if probe:
        probe.verify(plan, master)
    return master
