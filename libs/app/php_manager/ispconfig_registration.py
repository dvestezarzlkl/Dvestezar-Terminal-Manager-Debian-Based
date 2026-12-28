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
_WEBSITE_TYPES = "web_domain.type IN ('vhost', 'vhostsubdomain', 'vhostalias')"
SAPI_WEBSITE_MODES = {"fpm": "php-fpm", "cgi": "fast-cgi"}
SAPI_REGISTRATION_FIELDS = {
    "fpm": "php_fpm_init_script",
    "cli": "php_cli_binary",
    "cgi": "php_fastcgi_binary",
}


@dataclass(frozen=True)
class Registration:
    record_id: int
    active: bool
    values: dict[str, str]
    server_id: int | None = None
    web_count: int | None = None
    fpm_web_count: int | None = None
    cgi_web_count: int | None = None
    name: str | None = None
    client_id: int | None = None
    sort_priority: int | None = None
    jailkit_section: str | None = None


@dataclass(frozen=True)
class AssignedWebsite:
    domain: str
    active: bool


def _read_ispconfig(client: str, select_sql: str) -> list[list[str]]:
    query = f"START TRANSACTION READ ONLY; {select_sql}; ROLLBACK;"
    result = subprocess.run(
        [client, "--no-defaults", "--protocol=socket", "--batch", "--skip-column-names",
         "--connect-timeout=3", "--user=root", "--database=dbispconfig", "--execute", query],
        env={"PATH": os.defpath, "LANG": "C.UTF-8"}, capture_output=True,
        text=True, timeout=5, check=True,
    )
    return list(csv.reader(io.StringIO(result.stdout), delimiter="\t", quoting=csv.QUOTE_NONE))


def _ispconfig_client() -> str:
    return next(path for path in ("/usr/bin/mariadb", "/usr/bin/mysql") if Path(path).is_file())


def read_assigned_websites(record: Registration, sapi: str) -> tuple[AssignedWebsite, ...] | None:
    """Read site names and enablement for one ISPConfig registration and explicit PHP mode."""
    mode = SAPI_WEBSITE_MODES.get(sapi)
    if (mode is None or type(record.server_id) is not int or record.server_id < 1
            or type(record.record_id) is not int or record.record_id < 1):
        return None
    try:
        rows = _read_ispconfig(_ispconfig_client(), (
            "SELECT web_domain.domain, web_domain.active FROM web_domain "
            f"WHERE web_domain.server_id = {record.server_id} AND web_domain.server_php_id = {record.record_id} "
            f"AND {_WEBSITE_TYPES} AND web_domain.php = '{mode}' ORDER BY web_domain.domain, web_domain.domain_id"
        ))
        websites = []
        for row in rows:
            if (len(row) != 2 or not row[0] or not row[0].isprintable()
                    or "\\" in row[0] or row[1] not in ("y", "n")):
                return None
            websites.append(AssignedWebsite(row[0], row[1] == "y"))
        return tuple(websites)
    except (OSError, ValueError, StopIteration, subprocess.SubprocessError):
        return None


def _local_server_id() -> int:
    with _CONFIG.open(encoding="utf-8") as config:
        data = config.read(65_537)
    matches = _SERVER_ID.findall(data)
    if len(data) > 65_536 or len(matches) != 1 or int(matches[0]) < 1:
        raise ValueError("ISPConfig local server ID unavailable")
    return int(matches[0])


def read_registrations() -> tuple[Registration, ...] | None:
    """Return records for the configured local server, or None without evidence."""
    try:
        server_id = _local_server_id()
        client = _ispconfig_client()
        web_count_query = (
            "(SELECT COUNT(DISTINCT web_domain.domain_id) FROM web_domain "
            "WHERE web_domain.server_id = server_php.server_id "
            "AND web_domain.server_php_id = server_php.server_php_id "
            f"AND {_WEBSITE_TYPES}"
        )
        usage_columns = f", {web_count_query})"
        mode_usage_columns = usage_columns + "".join(
            f", {web_count_query} AND web_domain.php = '{mode}')" for mode in SAPI_WEBSITE_MODES.values()
        )

        def fetch(extra: str) -> list[list[str]]:
            return _read_ispconfig(client, (
                f"SELECT server_php_id, active, {', '.join(_FIELDS)}{extra} FROM server_php "
                f"WHERE server_id = {server_id} ORDER BY server_php_id LIMIT 1001"
            ))

        for extra in (mode_usage_columns, usage_columns, ""):
            try:
                rows = fetch(extra)
                break
            except subprocess.CalledProcessError:
                # Older schemas or narrower grants may expose fewer usage fields.
                continue
        else:
            return None
        if len(rows) > 1000:
            return None
        return tuple(_registration_row(row, server_id) for row in rows)
    except (OSError, ValueError, StopIteration, subprocess.SubprocessError):
        return None


def _registration_row(row: list[str], server_id: int) -> Registration:
    """Parse the shared registration fields and any available usage columns."""
    end = 2 + len(_FIELDS)
    if len(row) not in (end, end + 1, end + 3) or row[1] not in ("y", "n"):
        raise ValueError("Invalid ISPConfig registration")
    record_id = int(row[0])
    count = int(row[end]) if len(row) > end else None
    fpm_count = int(row[end + 1]) if len(row) > end + 1 else None
    cgi_count = int(row[end + 2]) if len(row) > end + 2 else None
    if (record_id <= 0 or (count is not None and count < 0)
            or (fpm_count is not None and cgi_count is not None
                and (count is None or min(fpm_count, cgi_count) < 0 or fpm_count + cgi_count > count))):
        raise ValueError("Invalid ISPConfig usage counts")
    return Registration(record_id, row[1] == "y", dict(zip(_FIELDS, row[2:end])),
                        server_id, count, fpm_count, cgi_count)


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


def _normalise_field(field: str, value: str) -> str:
    return _unit(value) if field == "php_fpm_init_script" else _path(value)


def _field_matches(record: Registration, field: str, expected: str) -> bool:
    return _normalise_field(field, record.values.get(field, "")) == _normalise_field(field, expected)


def sapi_registrations(records: tuple[Registration, ...], field: str, expected: str) -> tuple[Registration, ...]:
    """Find all ISPConfig records referencing an observed SAPI endpoint."""
    return tuple(row for row in records if _field_matches(row, field, expected))


def sapi_registration_count(records: tuple[Registration, ...], field: str, expected: str) -> int:
    """Count configured ISPConfig records referencing an observed SAPI endpoint."""
    return len({row.record_id for row in sapi_registrations(records, field, expected)})


def field_values(binaries: list[dict], services: list[dict], pools: list[dict]) -> dict[str, str]:
    """Suggest only unambiguous fields proven by local observations."""
    by_sapi = {
        sapi: [row for row in binaries if row.get("sapi") == sapi and row.get("status") == "observed"]
        for sapi in ("cli", "cgi", "fpm")
    }
    service = _one(row.get("unit") for row in services)
    values = {
        # A managed CLI path is a stable endpoint. Never suggest the resolved immutable build.
        "php_cli_binary": _one(row["binary"] if row.get("provenance") == "managed-verified"
                               else _path(row.get("binary")) for row in by_sapi["cli"]),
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


@dataclass(frozen=True)
class RegistrationMatch:
    state: str
    observed: Registration | None = None
    why: str = ""
    checked_fields: frozenset[str] = frozenset()

    def for_field(self, field: str) -> "RegistrationMatch":
        """Return a conclusive registration result only for a checked local field."""
        return self if field in self.checked_fields else RegistrationMatch("unverified")

    @property
    def status(self) -> str:
        if self.state == "not_registered":
            return "Not registered"
        if self.state == "registered" and self.observed is not None:
            return f"{'Registered' if self.observed.active else 'Disabled'} #{self.observed.record_id}"
        return self.why or "Registration not verified"


def match_registration(values: dict[str, str], records: tuple[Registration, ...] | None) -> RegistrationMatch:
    """Distinguish a confirmed match, a conflict and missing evidence."""
    if records is None:
        return RegistrationMatch("unverified")
    expected_unit = values.get("php_fpm_init_script", "")
    cli = values.get("php_cli_binary", "")
    cgi = values.get("php_fastcgi_binary", "")
    if not (expected_unit or cli or cgi):
        return RegistrationMatch("unverified")
    candidates = [
        row for row in records
        if any(values.get(field) and _field_matches(row, field, values[field])
               for field in SAPI_REGISTRATION_FIELDS.values())
    ]
    if not candidates:
        return RegistrationMatch("not_registered", checked_fields=frozenset(values))
    if len(candidates) != 1:
        return RegistrationMatch("unverified", why="Multiple registrations")
    row = candidates[0]
    required = _FPM_FIELDS if expected_unit else (
        ("php_fastcgi_binary", "php_fastcgi_ini_dir") if cgi else ("php_cli_binary",)
    )
    if any(field not in values for field in required):
        return RegistrationMatch("unverified", row, f"Record #{row.record_id}, fields not verified")
    for field, expected in values.items():
        if not _field_matches(row, field, expected):
            return RegistrationMatch("unverified", row, f"Record #{row.record_id}, values differ")
    return RegistrationMatch("registered", row, checked_fields=frozenset(values))


def registration_status(values: dict[str, str], records: tuple[Registration, ...] | None) -> str:
    """Format the result of the reusable read-only registration match."""
    return match_registration(values, records).status
