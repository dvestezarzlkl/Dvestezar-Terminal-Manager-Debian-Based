"""Local read-only ISPConfig Additional PHP Versions lookup and field review."""

from dataclasses import dataclass
import csv
import io
import os
from pathlib import Path
import posixpath
import re
import subprocess
from typing import Any


_CONFIG = Path("/usr/local/ispconfig/server/lib/config.inc.php")
_SERVER_ID = re.compile(r"""(?m)^\s*\$conf\[['"]server_id['"]\]\s*=\s*['"]?(\d{1,9})['"]?\s*;""")
_FIELDS = ("php_cli_binary", "php_fastcgi_binary", "php_fastcgi_ini_dir",
           "php_fpm_init_script", "php_fpm_ini_dir", "php_fpm_pool_dir", "php_fpm_socket_dir")
_FPM_FIELDS = _FIELDS[3:]


@dataclass(frozen=True)
class Registration:
    record_id: int
    active: bool
    values: dict[str, str]


def read_registrations() -> tuple[Registration, ...] | None:
    """Return records for the configured local server, or None without evidence."""
    try:
        with _CONFIG.open(encoding="utf-8") as config:
            data = config.read(65_537)
        matches = _SERVER_ID.findall(data)
        if len(data) > 65_536 or len(matches) != 1 or int(matches[0]) < 1:
            return None
        client = next(path for path in ("/usr/bin/mariadb", "/usr/bin/mysql") if Path(path).is_file())
        query = (
            "START TRANSACTION READ ONLY; "
            f"SELECT server_php_id, active, {', '.join(_FIELDS)} FROM server_php "
            f"WHERE server_id = {int(matches[0])} ORDER BY server_php_id LIMIT 1001; ROLLBACK;"
        )
        result = subprocess.run(
            [client, "--no-defaults", "--protocol=socket", "--batch", "--skip-column-names",
             "--connect-timeout=3", "--user=root", "--database=dbispconfig", "--execute", query],
            env={"PATH": os.defpath, "LANG": "C.UTF-8"}, capture_output=True,
            text=True, timeout=5, check=True,
        )
        rows = list(csv.reader(io.StringIO(result.stdout), delimiter="\t", quoting=csv.QUOTE_NONE))
        if len(rows) > 1000:
            return None
        records = []
        for row in rows:
            if len(row) != 2 + len(_FIELDS) or row[1] not in ("y", "n"):
                return None
            record_id = int(row[0])
            if record_id <= 0:
                return None
            records.append(Registration(record_id, row[1] == "y", dict(zip(_FIELDS, row[2:]))))
        return tuple(records)
    except (OSError, ValueError, StopIteration, subprocess.SubprocessError):
        return None


def _one(values) -> str:
    values = {value for value in values if isinstance(value, str) and value}
    return next(iter(values)) if len(values) == 1 else ""


def _path(value: Any) -> str:
    if not isinstance(value, str) or not value.startswith("/") or not value.isprintable():
        return ""
    return os.path.realpath(value) if os.name == "posix" else posixpath.normpath(value)


def _parent(value: Any) -> str:
    if not isinstance(value, str) or not value.startswith("/") or not value.isprintable():
        return ""
    return _path(posixpath.dirname(value))


def _unit(value: str) -> str:
    name = Path(value).name
    if "/" in value and Path(value).parent != Path("/etc/init.d"):
        return ""
    return name.removesuffix(".service") if re.fullmatch(r"[a-zA-Z0-9_.@-]+", name) else ""


def field_values(binaries: list[dict], services: list[dict], pools: list[dict]) -> dict[str, str]:
    """Suggest only unambiguous fields proven by local observations."""
    by_sapi = {
        sapi: [row for row in binaries if row.get("sapi") == sapi and row.get("status") == "observed"]
        for sapi in ("cli", "cgi", "fpm")
    }
    service = _one(row.get("unit") for row in services)
    values = {
        "php_cli_binary": _one(_path(row.get("binary")) for row in by_sapi["cli"]),
        "php_fastcgi_binary": _one(_path(row.get("binary")) for row in by_sapi["cgi"]),
        "php_fastcgi_ini_dir": _one(_parent(row.get("ini", {}).get("Loaded Configuration File"))
                                    for row in by_sapi["cgi"]),
    }
    if service and _unit(service):
        values.update({
            "php_fpm_init_script": _unit(service),
            "php_fpm_ini_dir": _one(_parent(row.get("ini", {}).get("Loaded Configuration File"))
                                   for row in by_sapi["fpm"]),
            "php_fpm_pool_dir": _one(_parent(row.get("config")) for row in pools),
            "php_fpm_socket_dir": _one(
                _parent(row["listen"].get("path")) for row in pools
                if row.get("name") == "www" and row.get("listen", {}).get("kind") == "unix_socket"
            ),
        })
    return {name: value for name, value in values.items() if value}


def registration_status(values: dict[str, str], records: tuple[Registration, ...] | None) -> str:
    """Distinguish a confirmed match, a conflict and missing evidence."""
    if records is None:
        return "Registration not verified"
    expected_unit = values.get("php_fpm_init_script", "")
    cli = values.get("php_cli_binary", "")
    cgi = values.get("php_fastcgi_binary", "")
    if not (expected_unit or cli or cgi):
        return "Registration not verified"
    candidates = [
        row for row in records
        if (expected_unit and _unit(row.values["php_fpm_init_script"]) == expected_unit)
        or (cli and _path(row.values["php_cli_binary"]) == cli)
        or (cgi and _path(row.values["php_fastcgi_binary"]) == cgi)
    ]
    if not candidates:
        return "Not registered"
    if len(candidates) != 1:
        return "Multiple registrations"
    row = candidates[0]
    required = _FPM_FIELDS if expected_unit else (
        ("php_fastcgi_binary", "php_fastcgi_ini_dir") if cgi else ("php_cli_binary",)
    )
    if any(field not in values for field in required):
        return f"Record #{row.record_id}, fields not verified"
    for field, expected in values.items():
        actual = row.values[field]
        normalised = _unit(actual) if field == "php_fpm_init_script" else _path(actual)
        if normalised != expected:
            return f"Record #{row.record_id}, values differ"
    return f"{'Registered' if row.active else 'Disabled'} #{row.record_id}"
